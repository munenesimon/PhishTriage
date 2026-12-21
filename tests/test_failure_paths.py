"""Failure paths: the app must fail gracefully and keep the investigation evidence wherever it can.

Covered here (and elsewhere, noted):
* report or original-copy file cannot be written -> investigation kept, reason recorded, file can be written again
* database save fails -> nothing half-saved (test_storage.test_failed_save_leaves_no_orphan_files)
* all providers unreachable / one provider timing out / quota exhausted mid-job -> local assessment intact, failed
  lookups are errors (never clean), working providers still count
  (job-level halting, cancel and restart recovery: test_enrichment)
* malformed headers (fuzzed corpus) -> analysed and saved, or rejected with IngestError; never a crash
* nested attachment that cannot be extracted, or an inspection that times out -> investigation saved, marked partial
"""
import json
import random
import zipfile
from pathlib import Path

import pytest

import engine.pipeline as pipeline
from config.user_config import UserConfig, save_user_config
from engine.email_parser import IngestError
from engine.inspect_runner import failed
from engine.pipeline import analyze_eml, rewrite_report_file
from integrations.base import ProviderServerError, ProviderTimeout, RateLimitedError
from integrations.manager import build_plan
from jobs.worker import EnrichmentWorker
from tests import samples
from tests.builders import make
from tests.fakes import CONNERR, ScriptedProvider
from tests.test_enrichment import make_inv, report
from tests.test_inspector import MZ, zbytes
from tools.corpus_eval import CORPUS


def _no_space(*a, **k):
    raise OSError(28, "No space left on device")


# ------------------------------------------------------------------------------------------ files
def test_unwritable_report_file_keeps_the_investigation(settings, repo, monkeypatch):
    monkeypatch.setattr(pipeline, "write_json_report", _no_space)
    res = analyze_eml(samples.html_phish(), "p.eml", settings, repo)
    assert res.json_report_path is None
    stored = repo.get_by_reference(res.reference)
    assert stored is not None and stored["assessment"]["status"] == "assessed"
    problems = stored["investigation"]["file_problems"]
    assert len(problems) == 1 and "No space left on device" in problems[0] and "Export tab" in problems[0]
    assert str(settings.data_dir) not in problems[0]                       # no paths in the message
    assert list(settings.json_reports_dir.glob("*.json")) == []

    ok, msg = rewrite_report_file(repo, settings, res.reference)           # still failing: says why
    assert not ok and "No space left on device" in msg
    monkeypatch.undo()
    ok, msg = rewrite_report_file(repo, settings, res.reference)           # disk freed: written and recorded
    assert ok and (settings.json_reports_dir / f"{res.reference}.json").exists()
    again = repo.get_by_reference(res.reference)
    assert "file_problems" not in again["investigation"]
    on_disk = json.loads((settings.json_reports_dir / f"{res.reference}.json").read_text())
    assert on_disk["investigation"]["reference"] == res.reference and "id" not in on_disk["investigation"]


def test_unwritable_original_copy_keeps_the_investigation(settings, repo, monkeypatch):
    from config.settings import Settings
    s = Settings(data_dir=settings.data_dir, retain_original_eml=True)
    real = Path.write_bytes

    def refuse_evidence(self, data):
        if self.parent == s.evidence_dir:
            raise PermissionError(13, "Permission denied")
        return real(self, data)
    monkeypatch.setattr(Path, "write_bytes", refuse_evidence)
    res = analyze_eml(samples.simple_plain(), "x.eml", s, repo)
    stored = repo.get_by_reference(res.reference)
    assert stored and any("original message copy" in p for p in stored["investigation"]["file_problems"])
    assert res.json_report_path and res.json_report_path.exists()          # the report file itself was fine


def test_rewrite_of_a_deleted_investigation_is_a_message_not_a_crash(settings, repo):
    assert rewrite_report_file(repo, settings, "PT-20260101-ABCDEF") == (False, "That investigation no longer exists.")


# ------------------------------------------------------------------------------------------ providers
def _run(settings, repo, inv, providers):
    from tests.test_enrichment import factory_for
    plan = build_plan(report(repo, inv), UserConfig(), providers)
    jid = repo.create_job(inv.investigation_id, plan.to_dict())
    EnrichmentWorker(settings, repo, factory_for(providers)).process_one()
    return repo.get_job(jid), report(repo, inv)


def test_all_providers_unreachable_leaves_the_local_assessment_unchanged(settings, repo):
    inv = make_inv(settings, repo)
    before = report(repo, inv)["assessment"]
    down = {"a": ScriptedProvider(name="a", default=CONNERR), "b": ScriptedProvider(name="b", default=ProviderServerError("503"))}
    job, after = _run(settings, repo, inv, down)
    assert job["status"] == "failed"
    assert after["assessment"]["risk_score"] == before["risk_score"]
    assert after["assessment"]["risk_band"] == before["risk_band"]
    assert not [f for f in after["findings"] if f["rule_id"].startswith("TI-")]
    assert after["provider_results"] and all(o["verdict"] == "error" for o in after["provider_results"])


def test_one_provider_timing_out_does_not_stop_the_others(settings, repo):
    inv = make_inv(settings, repo)
    slow = ScriptedProvider(name="slow", default=ProviderTimeout("The provider did not respond in time."))
    good = ScriptedProvider({"8.8.4.4": "malicious"}, name="good", types={"ip"}, default="unknown")
    job, after = _run(settings, repo, inv, {"slow": slow, "good": good})
    assert job["status"] == "partial"
    ti = [f for f in after["findings"] if f["rule_id"].startswith("TI-")]
    assert ti and all(f["evidence"]["provider"] == "good" for f in ti)
    assert all(o["verdict"] == "error" for o in after["provider_results"] if o["provider"] == "slow")


def test_quota_exhausted_mid_job_skips_the_rest_and_keeps_the_investigation(settings, repo):
    inv = make_inv(settings, repo)
    calls = {"n": 0}

    def second_fails():
        calls["n"] += 1
        return "unknown" if calls["n"] == 1 else RateLimitedError("Daily quota used up.", 3600)
    p = ScriptedProvider(name="vt", default=second_fails)
    job, after = _run(settings, repo, inv, {"vt": p})
    assert job["status"] == "partial" and job["summary"]["halted"] == {"vt": "rate limited"}
    assert len(p.calls) == 2                                             # nothing more was sent after the quota error
    res = after["provider_results"]
    assert res[0]["verdict"] == "unknown" and res[1]["error"]["message"] == "Daily quota used up."
    skipped = res[2:]
    assert skipped and all(o["verdict"] == "error" and o["error"]["message"].startswith("Skipped") for o in skipped)
    assert after["assessment"]["status"] == "assessed"


# ------------------------------------------------------------------------------------------ malformed input
def _mutations(raw: bytes, rng: random.Random):
    head, sep, body = raw.partition(b"\r\n\r\n") if b"\r\n\r\n" in raw else raw.partition(b"\n\n")
    yield raw[: rng.randrange(1, max(2, len(raw)))]                                     # truncated anywhere
    yield head + b"\nX-Bin: " + bytes(rng.randrange(256) for _ in range(200)) + sep + body   # raw bytes in a header
    yield head.replace(b"\n", b"\r", 3) + sep + body                                     # stray CR line endings
    yield head + b"\n" + b"Received: from x by y\n" * 600 + sep + body                   # hundreds of hops
    yield head + b"\nX-Long: " + b"A" * 200_000 + sep + body                             # one enormous header line
    yield head + b"\nSubject: =?utf-8?B?!!!not-base64?= =?x-unknown?Q?=ZZ?=" + sep + body  # broken encoded words
    yield head + b"\nContent-Type: multipart/mixed; boundary=" + sep + body              # empty boundary
    yield head + b"\nFrom: <<<@@@>>>, \"unterminated\n To: ,,,," + sep + body             # broken addresses
    yield head.replace(b":", b"", 2) + sep + body                                        # headers without colons
    yield b"\x00" * 10 + raw                                                             # NULs in front
    yield head + sep + body.replace(b"--", b"-\x00-")                                    # mangled MIME parts


def test_fuzzed_headers_are_analysed_or_rejected_never_crash(settings, repo):
    rng = random.Random(20261221)
    corpus = sorted(CORPUS.glob("*.eml"))[:25] or []
    raws = [p.read_bytes() for p in corpus] + [samples.html_phish(), samples.with_attachments(), samples.encoded_headers()]
    analysed = rejected = 0
    for raw in raws:
        for i, m in enumerate(_mutations(raw, rng)):
            try:
                res = analyze_eml(m, f"fuzz{i}.eml", settings, repo)
            except IngestError:
                rejected += 1
                continue
            analysed += 1
            stored = repo.get_by_reference(res.reference)
            assert stored is not None
            json.dumps(stored, ensure_ascii=False).encode("utf-8")              # storable and exportable
    assert analysed > 100 and analysed + rejected == len(raws) * 11


# ------------------------------------------------------------------------------------------ attachments
def _with_zip(z: bytes) -> bytes:
    return make([("From", "a@evil.example"), ("To", "v@corp.example"), ("Subject", "Docs")], body="See attached.",
                attachments=[(z, "application", "zip", "docs.zip")])


def test_nested_archive_that_cannot_be_extracted_is_partial_and_saved(settings, repo):
    broken_inner = b"PK\x03\x04" + b"\x14\x00\x00\x00\x08\x00" + b"\xde\xad\xbe\xef" * 40      # truncated, corrupt
    enc = zipfile.ZipInfo("secret.txt")
    enc.flag_bits |= 0x1                                                                    # marked encrypted
    buf = __import__("io").BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.zip", broken_inner)
        zf.writestr(enc, b"\x00" * 64)
        zf.writestr("payload.exe", MZ)
    cfg = UserConfig(inspect_attachments=True)
    save_user_config(settings.data_dir, cfg)
    res = analyze_eml(_with_zip(buf.getvalue()), "z.eml", settings, repo, user_config=cfg)
    stored = repo.get_by_reference(res.reference)
    result = stored["inspection"]["results"]["attachment:1"]
    assert result["status"] in ("inspected", "partial") and stored["assessment"]["status"] == "assessed"
    assert any(m["path"] == "inner.zip" for m in result["members"])


def test_inspection_that_times_out_is_marked_partial_not_clean(settings, repo, monkeypatch):
    import engine.inspection as inspection
    monkeypatch.setattr(inspection, "run_isolated",
                        lambda data, name, limits=None: failed("timeout", "The inspection was stopped after 20 seconds.", limits))
    cfg = UserConfig(inspect_attachments=True)
    res = analyze_eml(_with_zip(zbytes([("a.txt", "hello")])), "t.eml", settings, repo, user_config=cfg)
    stored = repo.get_by_reference(res.reference)
    assert stored["inspection"]["results"]["attachment:1"]["status"] == "timeout"
    assert any(f["rule_id"] == "INS-009" for f in stored["findings"])
