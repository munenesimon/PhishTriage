"""PhishTriage: local Streamlit UI.

Security notes
* Bound to 127.0.0.1 via .streamlit/config.toml.
* Email-derived text is shown ONLY via st.text / st.code / st.dataframe, never via
  st.markdown/st.write or unsafe_allow_html, so message content cannot inject markup.
  (Headings use only constants and values produced by this program, such as risk bands.)
* Nothing is fetched or opened: URLs are displayed defanged. Optional DNS and threat-intelligence integrations can make
  network requests only when explicitly enabled; the IP Locator and GeoIP lookups are offline. Attachment inspection,
  YARA and Outlook .msg parsing run in an isolated worker (engine/sandbox.py; see docs/ISOLATION.md).
"""
from __future__ import annotations

import html
from collections import Counter
import json
import logging
import os
import re
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

from config.logging_setup import setup_logging
from config.secrets import SecretStore, SecretStoreError
from config.settings import APP_VERSION, Settings, load_settings
from config.user_config import UserConfig, load_user_config, save_user_config
from database.repository import Repository, RestoreError
from engine.defang import defang, defang_text, md_escape
from engine.dkim_check import dkim_available
from engine.ip_intelligence import GeoIP, clean_path, geo_text, locate_all, row_network, row_place
from engine.indicator_roles import ORDER, url_class, url_label
from engine.ingest import UPLOAD_TYPES
from engine.pipeline import BatchResult, IngestError, analyze_eml, analyze_paste, analyze_upload, rewrite_report_file
from engine.risk_scoring import score_text
from engine.scanners import ClamAV, ScannerError, load_yara_rules
from engine.watchlist import build_watchlist
from integrations.findings import NAMES, freshness_summary, provider_matrix, result_age
from integrations.base import ProviderError
from integrations.manager import build_plan
from integrations.registry import PROVIDER_CLASSES, build_providers
from jobs.worker import get_worker
from reports.exports import ExportError, export_json, export_pdf

st.set_page_config(page_title="PhishTriage", page_icon="🎣", layout="wide")



log = logging.getLogger("phishtriage.app")

TABLE_CSS = """<style>
[data-testid="stMainBlockContainer"] { padding-top: 4.2rem !important; }
[data-testid="stMetricValue"] { font-size: 1.6rem !important; }
/* Tables must never hide content: they fit the column and every cell wraps, including long unbroken strings such as
   hashes, base64 and URLs. !important is needed because Streamlit's own table styles come later and set nowrap. */
[data-testid="stTable"] table { width: 100% !important; max-width: 100% !important; }
[data-testid="stTable"] td, [data-testid="stTable"] th {
  vertical-align: top; white-space: normal !important; overflow-wrap: anywhere !important; }
[data-testid="stTable"] td *, [data-testid="stTable"] th * {
  white-space: pre-wrap !important; overflow-wrap: anywhere !important; max-width: 100% !important; }
/* Headers and short single-word values (rule IDs, severities, statuses) never break mid-word; only long text does.
   show_table marks short values as inline code, restyled here to look like plain text. */
[data-testid="stTable"] td code { background: none !important; border: 0 !important; padding: 0 !important;
  font: inherit !important; color: inherit !important; }
@media (min-width: 640px) {      /* on phones fitting the screen matters more, so short values may still wrap there */
  [data-testid="stTable"] td code { white-space: nowrap !important; overflow-wrap: normal !important; }
  [data-testid="stTable"] th, [data-testid="stTable"] th * { overflow-wrap: normal !important; word-break: normal !important; } }
</style>"""


def show_table(rows, **_ignored) -> None:
    """Read-only tables wrap their text onto as many lines as needed, so no cell content is cut off.

    SECURITY: st.table renders each cell as Markdown, so every value is escaped first (see md_escape)."""
    st.table([{k: table_cell(v) for k, v in row.items()} for row in rows], hide_index=True)


SHORT_TOKEN = re.compile(r"[A-Za-z0-9_:#+-]{1,24}")
DEFANGED_TOKEN = re.compile(r"(?:[A-Za-z0-9_:+-]|\[\.\]){1,32}")      # e.g. 93[.]99[.]104[.]210: every dot is bracketed


def table_cell(value) -> str:
    """A short single token made only of safe characters (no dots, slashes or @, so it cannot look like a link) is shown
    as inline code so it never wraps mid-word; everything else goes through md_escape and may wrap anywhere."""
    text = "" if value is None else str(value)
    short = SHORT_TOKEN.fullmatch(text) or (len(text) <= 32 and "[.]" in text and DEFANGED_TOKEN.fullmatch(text))
    return f"`{text}`" if short else md_escape(text)


def secret_store(settings: Settings) -> SecretStore:
    return SecretStore(settings.data_dir, use_default_keyring=os.environ.get("PHISHTRIAGE_SECRETS_BACKEND") != "file")


def _save_key(name: str, settings: Settings) -> None:
    """Button callback: store the key, then empty the password field so it never lingers in the page."""
    try:
        secret_store(settings).set(name, st.session_state.get(f"key_{name}", ""))
        st.session_state[f"flash_{name}"] = ("ok", "Key saved.")
    except SecretStoreError as exc:
        st.session_state[f"flash_{name}"] = ("err", str(exc))
    st.session_state[f"key_{name}"] = ""


@st.cache_resource
def get_services() -> tuple[Settings, Repository]:
    settings = load_settings()
    settings.ensure_dirs()
    setup_logging(settings.logs_dir)
    repo = Repository(settings)
    if not os.environ.get("PHISHTRIAGE_DISABLE_WORKER"):
        # One background worker per process (st.cache_resource survives Streamlit reruns)
        get_worker(settings, repo, lambda user: build_providers(user, secret_store(settings)))
    return settings, repo


FIDELITY_TEXT = {"original": "original bytes", "converted": "converted; not the original bytes",
                 "pasted": "pasted text; may differ from the original bytes"}


def show_text(label: str, value: str) -> None:
    st.caption(label)
    st.text(value if value else "(none)")


def addr_rows(addrs: list[dict]) -> list[dict]:
    return [{"display name": a["display_name"], "address": a["address"], "domain": a["domain"]} for a in addrs]


def lookup_status(report: dict) -> str:
    """One line so a score is never compared without knowing whether external lookups contributed."""
    results = report.get("provider_results") or []
    if not results:
        return ("External lookups: not run for this investigation (start them from the Lookups tab). "
                "The score uses local evidence only.")
    usable = [o for o in results if o.get("verdict") in ("malicious", "suspicious", "clean")]
    providers = sorted({o["provider"] for o in results})
    return (f"External lookups: {len(results)} result(s) from {', '.join(providers)}; {len(usable)} with a usable verdict; "
            f"{freshness_summary(results)}. They are included in the score.")


def render_authentication(report: dict) -> None:
    auth = report.get("authentication") or {}
    st.caption("Only results tied to a trusted receiving system, or verified locally, count as verified. "
               "Everything else is unverified and is not scored. " + "Even when verified, a pass only shows which systems sent the message and that the domain allowed them; it says nothing about whether the request or the links are legitimate (a hijacked account passes too).")
    show_table([{"check": m.upper(), "status": auth.get(m, {}).get("status", "unavailable"),
                   "result": auth.get(m, {}).get("result") or "-", "source": auth.get(m, {}).get("source") or "-"}
                  for m in ("spf", "dkim", "dmarc")], hide_index=True, width="stretch")
    dl = auth.get("dkim_local")
    if dl:
        st.caption("Local DKIM verification")
        st.text(f"Status: {dl['status']}. {dl.get('note', '')}")
        if dl.get("signatures"):
            show_table(dl["signatures"], hide_index=True, width="stretch")
        if dl.get("dns_queries"):
            st.text("DNS names queried: " + ", ".join(dl["dns_queries"]))
    for h in auth.get("headers", []):
        st.caption(f"Authentication-Results from {h['authserv_id'] or '(unknown)'}: "
                   f"{'TRUSTED' if h['trusted'] else 'UNVERIFIED'} ({h['reason']})")
        st.code(h["raw"], language=None)


def render_exports(report: dict, settings: Settings, repo: Repository) -> None:
    ref = report["investigation"]["reference"]
    problems = report["investigation"].get("file_problems") or []
    for p in problems:
        st.warning(p)                                         # constant wording plus an OS error name
    if any(p.startswith("The JSON report file") for p in problems):
        if st.button("Write the report file again", icon=":material/refresh:", key="rewrite_json"):
            ok, msg = rewrite_report_file(repo, settings, ref)
            (st.success if ok else st.error)(msg)
    st.caption("Exports are saved under your data directory and removed when you delete the investigation.")
    kinds = {
        "pdf": ("PDF report (indicators defanged)", lambda: export_pdf(repo, settings, ref)),
        "pdf_red": ("PDF, redacted for sharing", lambda: export_pdf(repo, settings, ref, redacted=True)),
        "json_red": ("JSON, redacted for sharing", lambda: export_json(repo, settings, ref, redacted=True)),
    }
    cols = st.columns(len(kinds))
    for col, (key, (label, fn)) in zip(cols, kinds.items()):
        with col:
            if st.button(label, key=f"gen_{key}_{ref}"):
                try:
                    st.session_state[f"export_{key}_{ref}"] = str(fn())
                except (ExportError, OSError) as exc:
                    st.error(str(exc))
            path = st.session_state.get(f"export_{key}_{ref}")
            if path and Path(path).exists():
                st.download_button("Download " + Path(path).name, Path(path).read_bytes(), file_name=Path(path).name,
                                   key=f"dl_{key}_{ref}", mime="application/pdf" if path.endswith(".pdf") else "application/json")
    with st.expander("Analyst raw-indicator PDF (live URLs as plain text)"):
        st.warning("This PDF shows indicators without defanging. Never click or paste them into a normal browser.")
        if st.checkbox("I understand", key=f"raw_ok_{ref}") and st.button("Create raw-indicator PDF", key=f"gen_raw_{ref}"):
            st.session_state[f"export_raw_{ref}"] = str(export_pdf(repo, settings, ref, raw_indicators=True))
        p = st.session_state.get(f"export_raw_{ref}")
        if p and Path(p).exists():
            st.download_button("Download " + Path(p).name, Path(p).read_bytes(), file_name=Path(p).name, key=f"dl_raw_{ref}", mime="application/pdf")
    st.caption("Redaction is best effort: bodies removed, email names and local parts masked, URL query values and tokens masked. "
               "Review before sharing.")


ACTIVE_STATES = ("pending", "running")


def job_panel(repo: Repository, inv_id: int) -> None:
    job = repo.latest_job(inv_id)
    if job is None:
        return
    st.caption("Latest lookup job")
    st.text(f"Status: {job['status']}   ({job['progress_done']}/{job['progress_total']} lookups)")
    if job["progress_total"]:
        st.progress(min(1.0, job["progress_done"] / job["progress_total"]))
    if job["error"]:
        st.error(job["error"])
    summ = job.get("summary") or {}
    if summ:
        st.text(f"Live: {summ.get('live', 0)}, from cache: {summ.get('cache_hits', 0)}, errors: {summ.get('errors', 0)}"
                + (f", stopped early: {summ['halted']}" if summ.get("halted") else ""))
    if job["status"] in ACTIVE_STATES and st.button("Cancel lookups", key=f"cancel_{job['id']}"):
        repo.request_cancel(job["id"])
    seen = st.session_state.get(f"jobstate_{job['id']}")
    st.session_state[f"jobstate_{job['id']}"] = job["status"]
    if seen in ACTIVE_STATES and job["status"] not in ACTIVE_STATES:
        st.rerun()          # refresh the whole page so the new assessment is shown


def render_enrichment(report: dict, settings: Settings, repo: Repository) -> None:
    inv_id, ref = report["investigation"]["id"], report["investigation"]["reference"]
    user = load_user_config(settings.data_dir)
    providers, unavailable = build_providers(user, secret_store(settings))
    st.caption("External lookups are optional and off by default. Nothing is sent until you confirm below. "
               "A result of 'unknown' means the provider had no usable answer; it is NOT the same as clean.")
    for name, why in unavailable.items():
        st.warning(f"{PROVIDER_CLASSES[name].display_name}: {why}. Fix this in Settings.")
    job = repo.latest_job(inv_id)
    active = bool(job and job["status"] in ACTIVE_STATES)

    if not providers:
        st.info("No lookup providers are ready. Enable one and add its API key in Settings, then come back.")
    else:
        send_urls = st.checkbox("Also send full URLs (they can contain private tokens or personal data)", False, key=f"urls_{ref}")
        if send_urls:
            st.warning("Full URLs, including query strings, will be sent to the providers below. Only continue if you are sure "
                       "they contain nothing private.")
        plan = build_plan(report, user, providers, send_urls=send_urls)
        disclosure = plan.disclosure()
        if disclosure:
            st.subheader("What will leave this computer")
            for name, rows in disclosure.items():
                st.text(f"{PROVIDER_CLASSES[name].display_name}: {len(rows)} lookup(s)")
            show_table([{"provider": PROVIDER_CLASSES[i.provider].display_name, "type": i.indicator_type,
                           "indicator (defanged)": defang(i.indicator)} for i in plan.items], hide_index=True, width="stretch")
            with st.expander("Exact values that will be sent"):
                for i in plan.items:
                    st.code(f"{i.provider}  {i.indicator_type}  {i.indicator}", language=None)
            st.text("Never sent: file contents, message text, recipient addresses, your own domains, private IPs.")
            if "urlscan" in disclosure:
                st.warning(f"URLScan.io will open these web pages in its own browser if it has no recent scan of them "
                           f"({user.urlscan_visibility} scan). The site sees a visit from URLScan, not from you, but a "
                           "phishing kit may notice that its link was checked.")
            names = ", ".join(PROVIDER_CLASSES[n].display_name for n in disclosure)
            ok = st.checkbox(f"I understand these indicators will be sent to {names}", key=f"consent_{ref}")
            if st.button("Start lookups", type="primary", disabled=not ok or active, key=f"start_{ref}"):
                try:
                    repo.create_job(inv_id, plan.to_dict())
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc))
        else:
            st.text("Nothing eligible to look up with the enabled providers.")
        if plan.skipped:
            with st.expander(f"Not sent ({len(plan.skipped)})"):
                show_table([{"type": s["type"], "indicator": defang(s["indicator"]) if s["type"] != "file_hash" else s["indicator"],
                               "reason": s["reason"]} for s in plan.skipped], hide_index=True, width="stretch")

    if job:
        (st.fragment(run_every=2)(job_panel) if active else job_panel)(repo, inv_id)

    results = report.get("provider_results") or []
    if results:
        st.subheader("Provider results")
        order, matrix = provider_matrix(results)
        summary = []
        for row in matrix:
            oldest = min(c for c, _ in row["checked"])
            sources = sorted({"cache" if cached else "live" for _, cached in row["checked"]})
            summary.append({"indicator (defanged)": defang(row["indicator"]), "type": row["type"].replace("_", " "),
                            **{NAMES.get(p, p): row["cells"].get(p, "not asked") for p in order},
                            "checked": f"{result_age(oldest) or 'just now'} ago ({', '.join(sources)})"})
        show_table(summary)
        st.caption("One row per indicator. 'unknown' means the provider had no usable answer; it is not the same as clean. "
                   "Conflicting verdicts are kept side by side, never averaged.")
        with st.expander("Details: check times, reference links and errors"):
            show_table([{"provider": NAMES.get(o["provider"], o["provider"]), "indicator (defanged)": defang(o["indicator"]),
                         "checked (UTC)": o["checked_at"][:16].replace("T", " "),
                         "source": "cache" if o.get("cache_status") == "cache" else "live",
                         **({"error": (o.get("error") or {}).get("message", "")} if any(r.get("error") for r in results) else {}),
                         "reference (defanged)": o.get("reference") or "-"}
                        for o in results])
            st.caption("Cached results keep the time the provider was actually asked. Reference links are defanged; "
                       "copy one into a browser yourself only if you need the provider's page.")


def render_scanners(report: dict) -> None:
    sc = report.get("scanners") or {}
    if not sc:
        return
    st.subheader("Local scanners")
    labels = {"clamav": "ClamAV", "yara": "YARA"}
    for name, sec in sc.items():
        if sec["status"] == "unavailable":
            st.warning(f"{labels.get(name, name)}: not run. {sec['note']} This is unknown, not clean.")
            continue
        rows = []
        for r in sec["results"]:
            if name == "clamav":
                found = ", ".join(r.get("signatures", [])) or "-"
            else:
                found = ", ".join(f"{m['rule']} ({m['severity']})" for m in r.get("matches", [])) or "-"
            rows.append({"scanner": labels.get(name, name), "target": r["ref"], "name": r["name"],
                         "result": r["status"].replace("_", " "), "found": found, "note": r.get("note", "")})
        if rows:
            show_table(rows)
        else:
            st.caption(f"{labels.get(name, name)}: nothing to scan "
                       f"({'the message has no attachments' if name == 'clamav' else 'no content'}).")
    st.caption("'clean' and 'no match' only mean nothing known was found; they are not proof that a file is safe.")


def render_inspection(report: dict) -> None:
    ins = report.get("inspection") or {}
    if not ins.get("enabled"):
        if any(a["detected_type"].startswith("zip") or a["detected_type"] == "pdf" for a in report["message"]["attachments"]):
            st.info("This message has a PDF or ZIP-type attachment. Contents inspection is off: turn it on in Settings and analyse "
                    "the file again. Files are opened in memory in an isolated process; nothing is extracted, "
                    "rendered or run.")
        return
    st.subheader("Attachment contents (static inspection)")
    st.caption("Opened in memory in an isolated process. Nothing was extracted to disk or executed.")
    for ref, r in ins["results"].items():
        st.text(f"{ref}  {r.get('filename', '')}: {r['status']}")
        if r.get("isolation"):
            st.caption("Isolation: " + md_escape(str(r["isolation"])))
        for n in r["notes"]:
            st.text(f"  note: {n}")
        arch = r.get("archive") or {}
        if arch and r.get("format") != "pdf":
            st.text(f"  members: {arch.get('members', 0)}, largest compression ratio: {arch.get('max_ratio', 0)}, "
                    f"encrypted: {arch.get('encrypted_members', 0)}, bytes read: {arch.get('bytes_read', 0)}")
        for m in r["members"]:
            if m.get("pdf"):
                st.text("  " + pdf_summary(m))
        if r["members"]:
            show_table([{"member": m["path"], "type": m["detected_type"] or "-", "size": m["size"],
                           "ratio": m["ratio"], "flags": ", ".join(m["flags"] + m["content_flags"]),
                           "script markers": ", ".join(m["script_markers"]), "read": m["read"],
                           "sha256": m["sha256"] or ""} for m in r["members"]], hide_index=True, width="stretch")
            if r["members_omitted"]:
                st.text(f"  ... {r['members_omitted']} more member(s) not listed")
        office = r.get("office") or {}
        md = office.get("metadata") or {}
        if md:
            st.caption("Document properties (as written by whoever created the file; easily forged)")
            show_table([{"property": k.replace("_", " "), "value": v} for k, v in md.items()], hide_index=True, width="stretch")
        for label, key in (("Hidden sheets", "hidden_sheets"), ("Very hidden sheets", "very_hidden_sheets"),
                           ("Excel 4.0 macro sheets", "macro_sheets")):
            if office.get(key):
                st.text(f"  {label}: {', '.join(office[key])}")
        if office.get("external_links"):
            st.text("  External workbook links: " + ", ".join(defang(u) for u in office["external_links"]))
        if office.get("risky_formulas"):
            st.caption("Formulas that reach outside the workbook (shown as text; never evaluated)")
            show_table([{"function": f["function"], "formula": defang_text(f["formula"])} for f in office["risky_formulas"]],
                         hide_index=True, width="stretch")
        if office.get("hidden_content"):
            st.caption("Text a reader of the document would not see")
            show_table([{"where": h["where"], "technique": h["technique"], "text (defanged)": defang_text(h["text"])}
                          for h in office["hidden_content"]], hide_index=True, width="stretch")
        render_decoded([(m["path"], d) for m in r["members"] for d in (m.get("decoded") or [])], ref)
        iocs = r.get("iocs") or {}
        if any(iocs.get(k) for k in iocs):
            st.caption("Indicators found inside the attachment (defanged)")
            show_table([{"type": k, "value": defang(v)} for k in ("urls", "domains", "ips", "emails") for v in iocs.get(k, [])],
                         hide_index=True, width="stretch")


def pdf_summary(m: dict) -> str:
    """One line describing a parsed PDF (pages, encryption, scans, fonts that could not be read, embedded files)."""
    p = m["pdf"]
    parts = [f"PDF {m['path']}: {p['pages']} page(s)"]
    if p["encrypted"]:
        parts.append("encrypted (text not examined)")
    if p["ocr_pages"]:
        parts.append("invisible OCR text over scanned images on page(s) " + ", ".join(map(str, p["ocr_pages"][:10]))
                     + " (normal for searchable scans; not counted as hidden)")
    if p["unreadable_glyphs"]:
        parts.append(f"{p['unreadable_glyphs']} character(s) in fonts without a Unicode map could not be read")
    for e in p["embedded"]:
        parts.append(f"embedded file: {e['type']}, {e['size']} bytes, sha256 {e['sha256'] or '-'}")
    return "; ".join(parts)


def located_ips(report: dict, settings: Settings) -> tuple[list[dict], list[str], bool]:
    """Every extracted IP run through the offline locator automatically. Returns (rows, notes, database configured)."""
    cfg = load_user_config(settings.data_dir)
    with GeoIP(cfg.geoip_city_db, cfg.geoip_asn_db) as geo:
        rows, notes = locate_all(report, geo if geo.configured else None)
        return rows, notes, geo.configured


def render_ip_table(report: dict, settings: Settings) -> None:
    rows, notes, configured = located_ips(report, settings)
    st.caption("IP addresses, located automatically (offline; nothing is sent anywhere; not used in scoring)")
    if not rows:
        st.text("No IP addresses were extracted from this message.")
        return
    show_table([{"ip (defanged)": defang(r["ip"]), "scope": r["scope"], "found in": ", ".join(r["found_in"]),
                   "network (country / AS)": row_network(r), "approx. place": row_place(r), "note": r["note"]}
                  for r in rows], hide_index=True, width="stretch")
    for n in notes:
        st.warning(n)
    if not configured and any(r["public"] for r in rows):
        st.caption("Add GeoLite2 City/ASN files in Settings to see country, place and network owner for public addresses.")


def render_decoded(items: list[tuple[str, dict]], key: str) -> None:
    """Decoded base64: a table, then each readable result as defanged text (shown, never executed or fetched)."""
    if not items:
        return
    st.caption("Encoded (base64) content decoded in memory")
    show_table([{"where": w, "decoded type": d["type"], "size": d["size"], "script markers": ", ".join(d.get("script_markers", [])),
                   "indicators found": d.get("indicators", 0), "sha256": d.get("sha256") or ""} for w, d in items],
                 hide_index=True, width="stretch")
    for n, (w, d) in enumerate(items):
        if d.get("text"):
            with st.expander(f"Decoded text {n + 1}: {w} ({d['size']} bytes)"):
                st.caption("Links, addresses and IPs are defanged. Treat this as hostile content.")
                st.code(defang_text(d["text"]), language=None)


def render_hidden_message(report: dict) -> None:
    hc = report.get("hidden_content") or {}
    hidden, inv, dec = hc.get("hidden_text", []), hc.get("invisible_chars", []), hc.get("decoded", [])
    st.caption("Hidden and encoded text in the message")
    if not (hidden or inv or dec):
        st.text("None found: no hidden HTML text, invisible characters or decodable base64 in the message.")
        return
    if hidden:
        show_table([{"where": h["where"], "technique": h["technique"], "characters": h["chars"], "text (defanged)": defang_text(h["text"])}
                      for h in hidden], hide_index=True, width="stretch")
    for i in inv:
        st.text(f"Invisible characters in the {i['where']}: " + ", ".join(f"{k} x{v}" for k, v in i["counts"].items())
                + (f" ({i['splits_words']} splitting words)" if i["splits_words"] else ""))
    render_decoded([(d["where"], d) for d in dec], "msg")



# --- Report summary --------------------------------------------------------------------------------------------------
# Only constants and program-produced values (bands, counts, rule titles from our own templates passed through
# md_escape) go into markdown; anything taken from the email is shown with st.text.
VERDICT = {
    "high": ("High risk", "Treat this as phishing.", "#b42318", "#fef3f2", "#fda29b"),
    "medium": ("Medium risk", "Suspicious. Verify with the sender through a channel you trust before acting.",
               "#b54708", "#fffaeb", "#fec84b"),
    "low": ("Low risk", "No strong warning signs found. This is not proof that the message is safe.",
            "#027a48", "#ecfdf3", "#6ce9a6"),
    "inconclusive": ("Inconclusive", "There is not enough evidence to judge this message.",
                     "#475467", "#f2f4f7", "#d0d5dd"),
}
SEVERITY = {"critical": ("Critical", "red"), "high": ("High", "red"), "medium": ("Medium", "orange"),
            "low": ("Low", "blue"), "info": ("Info", "gray")}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]


VERDICT_DARK = {"high": ("#fda29b", "#3a1714", "#7a271a"), "medium": ("#fec84b", "#3a2a0b", "#7a4f0a"),
                "low": ("#6ce9a6", "#0d2e1f", "#05603a"), "inconclusive": ("#d0d5dd", "#1f242b", "#475467")}


def is_dark() -> bool:
    try:
        return st.context.theme.type == "dark"
    except Exception:                                    # older Streamlit or no browser context (tests)
        return False


def verdict_card(a: dict) -> None:
    title, advice, fg, bg, border = VERDICT[a["risk_band"]]
    text = "#344054"
    if is_dark():
        fg, bg, border = VERDICT_DARK[a["risk_band"]]
        text = "#d0d5dd"
    st.markdown(
        f'''<div style="background:{bg};border:1px solid {border};border-left:6px solid {fg};border-radius:10px;
        padding:14px 18px;margin:4px 0 10px 0"><div style="color:{fg};font-size:1.45rem;font-weight:700;
        line-height:1.2">{html.escape(title)}</div><div style="color:{text};margin-top:4px">{html.escape(advice)}</div></div>''',
        unsafe_allow_html=True)                       # constants only (band styles and advice text)


def render_verdict(report: dict) -> None:
    """The answer first: risk, why, and what to do now."""
    a = report["assessment"]
    if a.get("status") != "assessed":
        st.info("This investigation has not been assessed.")
        return
    verdict_card(a)
    results = report.get("provider_results") or []
    c1, c2, c3 = st.columns(3)
    capped = (a.get("uncapped_score") or 0) > a["risk_score"]
    c1.metric("Risk score", f"{a['risk_score']} / 100" + (" (capped)" if capped else ""),
              help="A total of evidence points, capped at 100. It is not a probability: 100 does not mean "
                   "'certainly malicious', only that the evidence filled the scale."
                   + (f" Before the caps the evidence added up to {a['uncapped_score']:g}." if capped else ""))
    c2.metric("Confidence", a["confidence"].capitalize(),
              help="How complete and trustworthy the evidence is, not how dangerous the message is.")
    c3.metric("External lookups", f"{len(results)} results" if results else "Not run",
              help="Reputation lookups are optional. Start them from the Lookups tab. Without them the score uses "
                   "only what is in the message.")
    titles = {(f["rule_id"], f["evidence_ref"]): f["title"] for f in report.get("findings", [])}
    top = sorted(a.get("contributions", []), key=lambda c: -c.get("after_caps", c["counted_points"]))[:3]
    if top:
        st.markdown("**Main reasons**")
        st.text("\n".join("\u2022 " + (c.get("title") or titles.get((c["rule_id"], c["evidence_ref"]), c["rule_id"])) for c in top))
    actions = a.get("recommended_actions") or []
    if actions:
        st.markdown("**What to do now**")
        for line in actions[:3]:
            st.markdown("- " + md_escape(line))
        if len(actions) > 3:
            with st.expander(f"{len(actions) - 3} more recommendations"):
                for line in actions[3:]:
                    st.markdown("- " + md_escape(line))


def render_findings_grouped(report: dict) -> None:
    """What was found, most serious first, in plain language. Informational notes are folded away."""
    findings = sorted(report.get("findings", []), key=lambda f: SEV_ORDER.index(f["severity"])
                      if f["severity"] in SEV_ORDER else 9)
    if not findings:
        st.text("Nothing suspicious was found in this message.")
        return
    main = [f for f in findings if f["severity"] != "info"]
    info = [f for f in findings if f["severity"] == "info"]

    def one(f: dict) -> None:
        with st.container(border=True):
            label, colour = SEVERITY.get(f["severity"], (f["severity"], "gray"))
            c1, c2 = st.columns([1, 6])
            with c1:
                st.badge(label, color=colour)
                st.caption(f["rule_id"])
            with c2:
                st.markdown(f"**{md_escape(f['title'])}**")     # escaped: titles can quote names from the email
                st.text(f["rationale"])
                if f["evidence_status"] != "verified":
                    st.caption(f"Evidence: {md_escape(f['evidence_status'])}")
    for f in main:
        one(f)
    if info:
        with st.expander(f"Informational notes ({len(info)}): context, not counted as warning signs"):
            for f in info:
                one(f)


def render_score_detail(report: dict) -> None:
    a = report["assessment"]
    st.text(lookup_status(report))
    st.text(a["rationale"])
    st.markdown("**Why this confidence level**")
    st.text("\n".join(f"\u2022 {r}" for r in a["confidence_reasons"]))
    st.markdown("**Score contributions** (every point is traceable to a finding)")
    titles = {(f["rule_id"], f["evidence_ref"]): f["title"] for f in report.get("findings", [])}
    url_by_ref = {x["ref"]: x["url"] for x in report["message"]["urls"]}
    show_table([{"rule": c["rule_id"], "finding": c.get("title") or titles.get((c["rule_id"], c["evidence_ref"]), ""),
                 "evidence": defang(c["evidence_ref"] + (" " + url_by_ref[c["evidence_ref"]]
                                                         if c["evidence_ref"] in url_by_ref else "")),
                 "weight": c["weight"], "counted": c["counted_points"],
                 "after caps": c.get("after_caps", c["counted_points"]), "how it was counted": c["note"] or "-"}
                for c in a["contributions"]])
    st.caption("'after caps' is what each row finally adds; the rows add up to the score. Rows that share a signal "
               "group (for example, results for the same site) count once in full and then x0.25.")
    for line in a["caps_applied"]:
        st.text(f"Cap applied: {line}")


def render_report(report: dict, settings: Settings, repo: Repository) -> None:
    inv, msg = report["investigation"], report["message"]
    top = msg["messages"][0]
    src = inv.get("source") or {"label": "Email file (.eml)", "fidelity": "original", "notes": []}

    st.caption(f"Investigation {inv['reference']}  \u00b7  rules {inv['rules_version']}")
    st.text(f"Subject: {top['subject'] or '(none)'}\n"
            f"From:    {', '.join(x['address'] for x in top['from']) or '(none)'}")
    if msg["incomplete"]:
        st.warning("Parsing limits were reached: analysis is incomplete and the result is treated as unknown where appropriate.")
    if inv.get("file_problems"):
        st.warning("The investigation is saved, but some of its files could not be written. See the Export tab.")
    render_verdict(report)

    tabs = st.tabs(["Findings", "Score details", "Message", "Links & files", "Lookups", "Export"])
    with tabs[0]:
        render_findings_grouped(report)
    with tabs[1]:
        if report["assessment"].get("status") == "assessed":
            render_score_detail(report)
        with st.expander("Raw evidence for each finding"):
            for f in report["findings"]:
                if f["evidence"]:
                    st.caption(f"{f['rule_id']} ({md_escape(f['evidence_ref'])})")
                    st.code(json.dumps(f["evidence"], indent=2, ensure_ascii=True)[:4000], language="json")
    with tabs[4]:
        render_enrichment(report, settings, repo)
    with tabs[2]:
        st.markdown("**Headers**")
        show_table([{"header": "Subject", "value": top["subject"] or "(none)"},
                    {"header": "Date", "value": top["date"] or "(none)"},
                    {"header": "Message-ID", "value": top["message_id"] or "(none)"}])
        for title, key in (("From", "from"), ("Reply-To", "reply_to"), ("Return-Path", "return_path"),
                           ("Sender", "sender"), ("To", "to"), ("Cc", "cc")):
            if top[key]:
                st.caption(title)
                show_table(addr_rows(top[key]), hide_index=True, width="stretch")
        st.caption("Received chain (most recent hop first)")
        for hop in top["received"]:
            st.code(hop, language=None)
        if len(msg["messages"]) > 1:
            st.caption(f"Nested messages: {len(msg['messages']) - 1}")
            show_table([{"path": m["path"], "depth": m["depth"], "subject": m["subject"],
                           "from": ", ".join(x["address"] for x in m["from"])} for m in msg["messages"][1:]],
                         hide_index=True, width="stretch")
        render_hidden_message(report)
        with st.expander("Message body (shown as escaped text; HTML is never rendered)"):
            st.caption("Plain text part")
            st.code(top["text_body"]["text"] or "(none)", language=None)
            st.caption("HTML part, source")
            st.code(top["html_source"]["text"] or "(none)", language=None)
        for w in msg["warnings"]:
            st.text(f"Parsing note: {w}")
        st.markdown("**Sender authentication (SPF, DKIM, DMARC)**")
        render_authentication(report)
    with tabs[3]:
        st.markdown("**Links**")
        st.caption("Indicators are defanged. Nothing is opened or fetched.")
        brands = {w.domain for w in build_watchlist(load_user_config(settings.data_dir)) if w.kind == "brand"}
        show_table([{"ref": u["ref"], "url (defanged)": u["defanged"], "role": url_label(u, brands),
                     "sources": ", ".join(u["sources"]), "link text": " | ".join(u["anchor_texts"]), "seen": u["count"]}
                    for u in sorted(msg["urls"], key=lambda u: ORDER.index(url_class(u, brands)))])
        st.caption("Sorted by role: links the reader is asked to follow first, then icons, email addresses and images.")
        st.caption("Domains")
        show_table([{"domain (defanged)": d} for d in msg["domains_defanged"]], hide_index=True, width="stretch")
        render_ip_table(report, settings)
        if msg.get("relays"):
            st.caption("Mail relays from the Received chain (hop 1 = most recent). These are what each server wrote; only "
                       "hops added by your own trusted receiving system can be relied on, and anyone can add fake lower "
                       "hops. They are context and are not scored.")
            show_table([{"hop": r["hop"], "from (as announced)": defang(r["from_host"]) if r["from_host"] else "",
                           "reverse DNS": defang(r["rdns"]) if r["rdns"] else "", "ip": defang(r["ip"]) if r["ip"] else "",
                           "network (country / AS)": geo_text(r.get("geo")), "received by": defang(r["by_host"])}
                          for r in msg["relays"]], hide_index=True, width="stretch")
        st.markdown("**Attachments**")
        if not msg["attachments"]:
            st.text("No attachments.")
        show_table([{"ref": x["ref"], "filename": x["filename"], "declared type": x["declared_mime"],
                       "detected type": x["detected_type"], "size": x["size"], "sha256": x["sha256"],
                       "flags": ", ".join(x["filename_flags"] + x.get("content_flags", [])), "note": x["note"]}
                      for x in msg["attachments"]], hide_index=True, width="stretch")
        st.caption("Attachments are never run or stored. Archive contents are examined only if you enabled inspection.")
        render_scanners(report)
        render_inspection(report)
    with tabs[5]:
        render_exports(report, settings, repo)
        text = json.dumps(report, indent=2, ensure_ascii=False)
        st.download_button("Download full JSON report", text, file_name=f"{inv['reference']}.json", mime="application/json")
        with st.expander("Case details"):
            show_text("Reference", inv["reference"])
            show_text("Message SHA-256", inv["message_sha256"])
            show_text("Rules version", inv["rules_version"])
            show_text("Source", f"{src['label']} ({FIDELITY_TEXT.get(src['fidelity'], src['fidelity'])})"
                      + (f", message {src['index']} of {src['total']}" if src.get("index") else ""))
            for note in src.get("notes", []):
                st.text("  " + note)                            # may quote attachment names: plain text only
        with st.expander("Raw JSON report"):
            st.code(text[:50_000], language="json")
    with st.expander("Limitations of this assessment"):
        st.text("\n".join(f"\u2022 {line}" for line in report["limitations"]))


def _take_batch(batch: BatchResult, name: str) -> None:
    """Remember what was analysed: one message opens directly, several open the batch summary."""
    if len(batch.results) == 1 and not batch.skipped:
        st.session_state["current"] = batch.results[0].reference
        st.session_state.pop("batch", None)
    else:
        st.session_state["batch"] = {"name": name, "format": batch.format, "refs": [r.reference for r in batch.results],
                                     "skipped": batch.skipped, "notes": batch.notes}
        st.session_state.pop("current", None)


def render_batch(b: dict, repo: Repository) -> None:
    st.subheader(f"Mailbox: {len(b['refs'])} message(s) analysed")
    st.text(b["name"])
    for n in b["notes"]:
        st.warning(n)
    rows = []
    for ref in b["refs"]:
        r = repo.get_by_reference(ref)
        if not r:
            continue
        a, top = r["assessment"], r["message"]["messages"][0]
        sender = ", ".join(x["address"] for x in top.get("from", [])) or "(none)"
        main = [c["rule_id"] for c in sorted(a.get("contributions", []), key=lambda c: -c["counted_points"])][:3]
        rows.append({"no.": (r["investigation"].get("source") or {}).get("index", ""), "risk": a["risk_band"],
                     "score": a["risk_score"], "confidence": a["confidence"], "from": sender,
                     "subject": top.get("subject") or "(none)", "main findings": ", ".join(main) or "-", "reference": ref})
    order = {"high": 0, "medium": 1, "low": 2}
    rows.sort(key=lambda x: (order.get(x["risk"], 3), -x["score"]))
    st.caption("Sorted by risk. Sender and subject are shown as plain text and defanged.")
    show_table(rows)
    if b["skipped"]:
        st.caption("Not analysed")
        show_table([{"message": label, "reason": why} for label, why in b["skipped"]])
    if rows:
        labels = {x["reference"]: f"#{x['no.']}  {x['risk'].upper()} {x['score']}  {x['subject'][:60]}" for x in rows}
        pick = st.selectbox("Open a message", list(labels), format_func=lambda k: labels[k], key="batch_pick")
        c1, c2 = st.columns(2)
        if c1.button("Open", type="primary"):
            st.session_state["current"] = pick
        if c2.button("Close mailbox"):
            st.session_state.pop("batch", None)
            st.session_state.pop("current", None)
            st.rerun()


def _new_analysis() -> None:
    st.session_state.pop("current", None)
    st.session_state.pop("batch", None)


def page_analyze(settings: Settings, repo: Repository) -> None:
    showing = bool(st.session_state.get("current") or st.session_state.get("batch"))
    if showing:
        st.button("Analyse another message", icon=":material/add:", on_click=_new_analysis)
        return _show_current(settings, repo)
    st.markdown("#### Check a suspicious email")
    st.write("Use the **original** message file: save it from your mail app rather than forwarding it, so the "
             "evidence stays intact. Nothing leaves this computer unless you start lookups yourself.")
    with st.expander("How do I get the original email file?"):
        st.markdown("- **Gmail:** open the message, then *More (⋮) > Download message* (.eml), or *Show original* "
                    "and copy everything into *Paste message source* below.\n"
                    "- **Outlook (desktop):** drag the message to a folder to get a `.msg` file.\n"
                    "- **Apple Mail:** *File > Save As*, format *Raw Message Source*, or drag it out (`.emlx`).\n"
                    "- **A whole mailbox:** Thunderbird or Google Takeout `.mbox` files work too (up to 200 messages).")
    mode = st.segmented_control("Input", ["Upload a file", "Paste message source"], default="Upload a file",
                                label_visibility="collapsed") or "Upload a file"
    batch: BatchResult | None = None
    try:
        if mode == "Upload a file":
            up = st.file_uploader("Email file (.eml, .msg, .emlx) or mailbox (.mbox)", type=UPLOAD_TYPES, accept_multiple_files=False,
                                  help="A mailbox file without an extension (Thunderbird, Gmail Takeout) can be renamed "
                                       "to .mbox. Outlook .msg files are converted; their DKIM signatures cannot be "
                                       "re-checked.")
            if up is not None and st.button("Analyse", type="primary", icon=":material/search:"):
                with st.spinner("Analysing..."):
                    batch = analyze_upload(up.getvalue(), up.name, settings, repo)
                name = up.name
        else:
            text = st.text_area("Raw message source", height=220, placeholder="Received: from ...\nFrom: ...\nSubject: ...",
                                help="Gmail: More > Show original > Copy to clipboard. Outlook: File > Properties for the "
                                     "headers, or View > View message source. Paste everything, headers first.")
            if text.strip() and st.button("Analyse", type="primary", icon=":material/search:"):
                with st.spinner("Analysing..."):
                    batch = analyze_paste(text, settings, repo)
                name = "pasted message"
    except IngestError as exc:
        st.error(str(exc))
    except Exception:
        log.exception("Unexpected error while analysing input")
        st.error("Unexpected error while analysing this input. Details were written to the log.")
    if batch is not None:
        _take_batch(batch, name)
        st.rerun()


def _show_current(settings: Settings, repo: Repository) -> None:
    if st.session_state.get("batch"):
        render_batch(st.session_state["batch"], repo)
    ref = st.session_state.get("current")
    if ref:
        report = repo.get_by_reference(ref)
        if report:
            if st.session_state.get("batch"):
                st.divider()
            render_report(report, settings, repo)


def show_deletion(out) -> None:
    if out.deleted:
        st.success(f"Deleted {len(out.deleted)} investigation(s), {out.files_removed} file(s).")
    for err in out.file_errors:
        st.error(err)
    if out.kept:
        st.warning("These were NOT deleted because a file could not be removed: " + ", ".join(out.kept))


RISK_MARK = {"high": "\U0001f534 high", "medium": "\U0001f7e0 medium", "low": "\U0001f7e2 low",
             "inconclusive": "\u26aa inconclusive"}


def page_history(settings: Settings, repo: Repository) -> None:
    st.markdown("#### Past investigations")
    total = repo.count()
    if total == 0:
        st.info("No investigations yet. Analyse a message and it will be listed here.")
        if st.button("Analyse a message", type="primary", icon=":material/mail:"):
            st.switch_page(PAGES["analyse"])
        return
    c1, c2 = st.columns([3, 1])
    with c1:
        term = st.text_input("Search", placeholder="reference, subject, sender, hash, URL, domain, IP or attachment name")
    with c2:
        band = st.selectbox("Risk", ["any", "high", "medium", "low", "inconclusive"])
    rows = [r for r in repo.list(term or None, limit=300) if band == "any" or r.risk_band == band]
    counts = {b: sum(1 for r in rows if r.risk_band == b) for b in ("high", "medium", "low")}
    st.caption(f"{len(rows)} shown of {total}  \u00b7  \U0001f534 {counts['high']} high  \u00b7  "
               f"\U0001f7e0 {counts['medium']} medium  \u00b7  \U0001f7e2 {counts['low']} low")
    if not rows:
        st.text("Nothing matches. Try a shorter search or another risk level.")
        return
    seen = Counter(r.sha256 for r in rows)
    table = st.dataframe(
        [{"risk": RISK_MARK.get(r.risk_band or "", "\u26aa not assessed"), "score": r.risk_score or 0,
          "subject": r.subject, "from": r.from_address, "analysed": r.created_at.strftime("%Y-%m-%d %H:%M"),
          "same email": f"{seen[r.sha256]}x" if seen[r.sha256] > 1 else "", "reference": r.reference}
         for r in rows],
        hide_index=True, width="stretch", on_select="rerun", selection_mode="multi-row", key="history_table",
        column_config={
            "score": st.column_config.ProgressColumn("score", min_value=0, max_value=100, format="%d"),
            "same email": st.column_config.TextColumn("same email", help="This exact message was analysed more than "
                                                     "once (identical file). Each analysis is kept separately."),
        })
    chosen = [rows[i].reference for i in table.selection.rows]
    st.caption("Tick a row to open it, or several to delete them.")
    if st.button("Open report", type="primary", icon=":material/open_in_new:", disabled=len(chosen) != 1,
                 help="Select one row (tick its box) to open it."):
        st.session_state.pop("batch", None)
        st.session_state["current"] = chosen[0]
        st.switch_page(PAGES["analyse"])
    with st.expander(f"Delete selected ({len(chosen)})", icon=":material/delete:"):
        confirm = st.checkbox(f"I understand: delete {len(chosen)} selected investigation(s) and their saved files",
                              disabled=not chosen)
        if st.button("Delete selected", disabled=not (chosen and confirm)):
            show_deletion(repo.delete(chosen))
    if st.session_state.get("flash"):
        st.info(st.session_state.pop("flash"))


def lines(text: str) -> list[str]:
    return [l.strip().lower() for l in text.splitlines() if l.strip()]


def _settings_about(settings: Settings, repo: Repository) -> None:
    st.text(f"PhishTriage {APP_VERSION}")
    show_text("Data directory (set PHISHTRIAGE_DATA_DIR to change)", str(settings.data_dir.resolve()))
    show_text("Original .eml retention", "ON" if settings.retain_original_eml else "OFF (default)")
    st.text(f"Limits: {settings.limits.max_eml_bytes // (1024 * 1024)} MB file, nesting depth "
            f"{settings.limits.max_nesting_depth}, {settings.limits.max_attachments} attachments")


def _settings_detection(settings: Settings, repo: Repository) -> None:
    st.caption("How messages are judged: which receiving systems you trust, your own domains, extra brands to watch, "
               "and whether attachments are opened for inspection.")
    cfg = load_user_config(settings.data_dir)
    trusted = st.text_area("Trusted receiving systems (authserv-ids, one per line)", "\n".join(cfg.trusted_authserv_ids),
                           help="Authentication-Results headers are only treated as verified when they come from one of "
                                "these systems and the Received chain supports it. Leave empty to treat all as unverified.")
    own = st.text_area("Your own domains (one per line): lookalikes of these are rated higher", "\n".join(cfg.own_domains))
    extra = st.text_area("Extra brands to watch for lookalikes (domains, one per line)", "\n".join(cfg.extra_watchlist))
    st.caption("Network access for analysis (off by default)")
    dns = st.checkbox("Allow DNS lookups", cfg.dns_lookups_enabled,
                      help="Needed for local DKIM verification. Reveals the signing domain to your DNS resolver.")
    dk = st.checkbox("Verify DKIM signatures locally", cfg.local_dkim_enabled,
                     disabled=not dkim_available(), help="Uses the optional dkimpy package. Requires DNS lookups.")
    if not dkim_available():
        st.text("dkimpy is not installed, so local DKIM verification is unavailable.")
    insp = st.checkbox("Inspect the contents of PDF and ZIP-type attachments", cfg.inspect_attachments,
                       help="Reads PDFs, archives and Office files in an isolated process: on Windows a Job Object (memory, "
                            "CPU, no other programs) at Low integrity (cannot write to your files). Nothing is rendered or "
                            "run. Network access is not blocked. Check it with: python -m tools.sandbox_check")
    if dk and not dns:
        st.warning("Local DKIM verification only runs when DNS lookups are also allowed.")
    if st.button("Save analysis settings"):
        cfg.trusted_authserv_ids, cfg.own_domains, cfg.extra_watchlist = lines(trusted), lines(own), lines(extra)
        cfg.dns_lookups_enabled, cfg.local_dkim_enabled, cfg.inspect_attachments = dns, dk, insp
        save_user_config(settings.data_dir, cfg)
        st.success("Saved. New investigations will use these settings.")


def _settings_scanners(settings: Settings, repo: Repository) -> None:
    st.caption("Scan attachments on this computer with ClamAV and your own YARA rules. Files stay in memory and are "
               "passed to ClamAV on its standard input; nothing is uploaded. A scanner that is missing or fails is "
               "reported as unknown, never as clean.")
    scfg = load_user_config(settings.data_dir)
    av_on = st.checkbox("Scan attachments with ClamAV", scfg.scanners.get("clamav", False), key="sc_clamav",
                        help="Install ClamAV and run freshclam to get signatures. clamdscan (with the ClamAV service "
                             "running) is much faster than clamscan, which loads its database every time.")
    av_path = st.text_input("ClamAV program (optional)", scfg.clamav_path, key="sc_clamav_path",
                            placeholder=r"C:\Program Files\ClamAV\clamscan.exe  (leave empty to search PATH and the usual install folder)")
    yara_on = st.checkbox("Scan attachments and the message with YARA rules", scfg.scanners.get("yara", False), key="sc_yara")
    yara_dir = st.text_input("YARA rules folder", scfg.yara_rules_dir, key="sc_yara_dir",
                             placeholder=r"C:\Users\you\yara-rules  (all .yar and .yara files inside)")
    c1, c2, c3 = st.columns(3)
    if c1.button("Save scanner settings"):
        scfg.scanners = {"clamav": av_on, "yara": yara_on}
        scfg.clamav_path, scfg.yara_rules_dir = clean_path(av_path), clean_path(yara_dir)
        save_user_config(settings.data_dir, scfg)
        st.success("Saved. New investigations will use these scanners.")
    if c2.button("Check ClamAV"):
        clam = ClamAV.locate(clean_path(av_path))
        if clam is None:
            st.error("ClamAV was not found at that path." if clean_path(av_path) else
                     "ClamAV was not found on PATH or in C:\\Program Files\\ClamAV. Type the full path to "
                     "clamscan.exe in the box above (the grey text is only a hint).")
        else:
            try:
                st.success(f"Found: {clam.version()}")
            except ScannerError as exc:
                st.error(str(exc))
    if c3.button("Check YARA rules"):
        try:
            _, n = load_yara_rules(clean_path(yara_dir))
            st.success(f"{n} rule file(s) compiled.")
        except ScannerError as exc:
            st.error(str(exc))


def _settings_ip(settings: Settings, repo: Repository) -> None:
    st.caption("Point these at GeoLite2 .mmdb files you downloaded yourself under MaxMind's terms (they are not bundled). "
               "Lookups are local; nothing is sent anywhere. Results are shown as context only and never scored.")
    gcfg = load_user_config(settings.data_dir)
    gcity = st.text_input("GeoLite2 City database (.mmdb)", gcfg.geoip_city_db, key="geoip_city")
    gasn = st.text_input("GeoLite2 ASN database (.mmdb)", gcfg.geoip_asn_db, key="geoip_asn")
    if st.button("Save paths and check", key="geoip_save"):
        gcfg.geoip_city_db, gcfg.geoip_asn_db = clean_path(gcity), clean_path(gasn)
        save_user_config(settings.data_dir, gcfg)
        with GeoIP(gcfg.geoip_city_db, gcfg.geoip_asn_db) as geo:
            status = geo.status()
        if not geo.configured:
            st.info("No databases configured. IP lookups will only classify the address.")
        for kind, info in status.items():
            if not info["configured"]:
                continue
            if info["ok"]:
                st.success(f"{kind.upper() if kind == 'asn' else kind.capitalize()} database OK: {info['file']}"
                           + (f" (built {info['built']}, {info['age_days']} days ago" + ("; consider updating)" if info["stale"] else ")") if "built" in info else ""))
            else:
                st.error(info["message"])


def _settings_lookups(settings: Settings, repo: Repository) -> None:
    st.caption("Lookups are always opt-in per investigation and show exactly what will be sent. Free tiers and terms can "
               "change: check each provider's current terms. Your own key does not override a provider's restrictions.")
    store = secret_store(settings)
    st.text(f"API keys are stored in: {store.backend_name}")
    if not store.is_secure_backend:
        st.warning("No operating-system credential store is available, so keys are kept in a local file that is not encrypted.")
    cfg = load_user_config(settings.data_dir)
    changed = False
    for name, cls in PROVIDER_CLASSES.items():
        with st.container(border=True):
            with st.container(horizontal=True, vertical_alignment="center", gap="small"):
                st.markdown(f"**{cls.display_name}**", width="content")
                st.badge("On" if cfg.providers_enabled.get(name, False) else "Off",
                         color="green" if cfg.providers_enabled.get(name, False) else "gray")
                st.badge("Key stored" if store.has(name) else "No key", color="blue" if store.has(name) else "gray")
            enabled = st.checkbox(f"Enable {cls.display_name}", cfg.providers_enabled.get(name, False), key=f"en_{name}")
            if enabled != cfg.providers_enabled.get(name, False):
                cfg.providers_enabled[name] = enabled
                changed = True
            if name == "virustotal":
                st.caption("Lookups only: PhishTriage never uploads files or submits URLs to VirusTotal. The free public API "
                           "allows 500 requests a day and 4 a minute and must not be used in commercial products or services.")
                ack = st.checkbox("I have read VirusTotal's terms and my use is allowed under them",
                                  cfg.virustotal_terms_acknowledged, key="vt_terms")
                if ack != cfg.virustotal_terms_acknowledged:
                    cfg.virustotal_terms_acknowledged = ack
                    changed = True
            if name == "urlscan":
                st.caption("Used only for full URLs you approve per investigation. An existing scan is reused when there is "
                           "one; otherwise URLScan's browser visits the page.")
                options = ["private", "unlisted", "public"]
                vis = st.selectbox("Visibility of new scans", options, options.index(cfg.urlscan_visibility), key="us_vis",
                                   help="private: only you. unlisted: shared with URLScan's security partners. "
                                        "public: anyone can find it, including the URL.")
                if vis != "private":
                    st.warning("Non-private scans share the full URL (which may contain a personal token) with others.")
                if vis != cfg.urlscan_visibility:
                    cfg.urlscan_visibility = vis
                    changed = True
            st.text_input(f"{cls.display_name} API key", type="password", key=f"key_{name}", placeholder="paste key, then press Save key")
            c1, c2, c3, _ = st.columns([1, 1, 1, 3])
            with c1:
                st.button("Save key", key=f"save_key_{name}", on_click=_save_key, args=(name, settings))
                flash = st.session_state.pop(f"flash_{name}", None)
                if flash:
                    (st.success if flash[0] == "ok" else st.error)(flash[1])
            with c2:
                if st.button("Remove key", key=f"rm_key_{name}"):
                    try:
                        store.delete(name)
                        st.success("Key removed.")
                    except SecretStoreError as exc:
                        st.error(str(exc))
            with c3:
                if st.button("Test key", key=f"test_key_{name}", help=cls.key_test_note):
                    try:
                        key = store.get(name)
                        if not key:
                            st.error("Save a key first.")
                        else:
                            cls(key).validate_key()
                            st.success("The provider accepted the key.")
                    except (ProviderError, SecretStoreError) as exc:
                        st.error(str(exc))
    if changed:
        save_user_config(settings.data_dir, cfg)
        st.success("Provider settings saved.")
    if st.button("Clear lookup cache", help="Forget saved provider answers so the next lookup asks the provider again."):
        st.success(f"Cleared {repo.clear_cache()} cached result(s).")


def _settings_data(settings: Settings, repo: Repository) -> None:
    st.markdown("**Backup and restore**")
    st.text("SQLite is not encrypted. Use full-disk encryption (BitLocker or LUKS).\n"
            "Deleting files is not guaranteed forensic erasure (SSD wear levelling, snapshots, backups).")
    name = st.text_input("Backup file name", value="phishtriage-backup.db")
    if st.button("Create database backup"):
        try:
            dest = repo.backup(settings.data_dir / "backups" / Path(name).name)
            st.success(f"Backup written to {dest}")
        except FileExistsError:
            st.error("A backup with that name already exists.")
    up = st.file_uploader("Restore from a backup (.db)", type=["db"], key="restore_up")
    if up is not None:
        st.warning("Restoring replaces the current database. A safety backup of the current one is made first. "
                   "Saved report files are not part of a database backup.")
        if st.checkbox("I understand, restore this backup") and st.button("Restore"):
            tmp = settings.temp_dir / "restore-upload.db"
            try:
                tmp.write_bytes(up.getvalue())
                info = repo.restore(tmp)
                st.success(f"Restored {info['restored_investigations']} investigation(s). Previous database saved to {info['pre_restore_backup']}")
            except RestoreError as exc:
                st.error(str(exc))
            finally:
                tmp.unlink(missing_ok=True)
    st.divider()
    st.markdown("**Delete everything**")
    typed = st.text_input("Type DELETE ALL to enable", key="delall")
    if st.button("Delete all investigations", disabled=typed != "DELETE ALL"):
        show_deletion(repo.delete_all())


SETTINGS_TABS = [("Detection", _settings_detection), ("Scanners", _settings_scanners), ("Lookups", _settings_lookups),
                 ("IP location", _settings_ip), ("Data", _settings_data), ("About", _settings_about)]


def page_settings(settings: Settings, repo: Repository) -> None:
    st.markdown("#### Settings")
    st.caption("Everything here is optional. PhishTriage works fully offline with the defaults.")
    for tab, (_, render) in zip(st.tabs([t for t, _ in SETTINGS_TABS]), SETTINGS_TABS):
        with tab:
            render(settings, repo)


def page_ip_locator(settings: Settings, repo: Repository) -> None:
    st.write("Classify IPv4 and IPv6 addresses and, optionally, look them up in a LOCAL MaxMind database. "
             "This page makes no network requests.")
    ref = st.session_state.get("current")
    report = repo.get_by_reference(ref) if ref else None
    if report is not None:
        st.subheader(f"Addresses from the open investigation ({ref})")
        render_ip_table(report, settings)
        st.divider()
        st.subheader("Look up one address in detail")
    else:
        st.info("Open or analyse an investigation and its IP addresses are listed and located here automatically.")
    value = st.text_input("IP address", placeholder="203.0.113.10, 8[.]8[.]8[.]8 or 2001:db8::1", key="iploc_value")
    precise = st.checkbox("Also show approximate coordinates and postal code (they look more precise than they are)",
                          False, key="iploc_precise")
    if not st.button("Inspect IP", type="primary", key="iploc_go"):
        return                                   # (not disabled when empty: a text box only commits on blur, which can swallow a first click)
    if not value.strip():
        st.warning("Enter an IP address first.")
        return
    cfg = load_user_config(settings.data_dir)
    try:
        with GeoIP(cfg.geoip_city_db, cfg.geoip_asn_db) as geo:
            res = geo.lookup(value, precise=precise)
    except ValueError as exc:
        st.error(str(exc))
        return
    st.subheader("Address classification")
    show_table([{"field": k, "value": str(res[k])} for k in ("ip", "version", "scope", "is_global")], hide_index=True, width="stretch")
    st.text(f"Defanged: {defang(res['ip'])}")
    st.info(res["message"])
    if res["geolocation"]:
        st.subheader("Approximate network location")
        g = {k: v for k, v in res["geolocation"].items() if k != "precise"}
        show_table([{"field": k, "value": str(v)} for k, v in g.items() if v is not None], hide_index=True, width="stretch")
        if res["geolocation"].get("precise"):
            st.warning("Coordinates and postal code are approximate and often point at a data centre, VPN or proxy.")
            show_table([{"field": k, "value": str(v)} for k, v in res["geolocation"]["precise"].items() if v is not None],
                         hide_index=True, width="stretch")
    if res["asn"]:
        st.subheader("Autonomous system")
        show_table([{"field": k, "value": str(v)} for k, v in res["asn"].items()], hide_index=True, width="stretch")
    for kind, info in res["database"].items():
        if info:
            st.caption(f"{kind} database built {info['built']} ({info['age_days']} days ago)")
    st.caption("Geolocation is context only. It is not used in scoring and says nothing about whether an address is safe.")


PAGES: dict[str, "st.Page"] = {}


def _page(fn):
    def run() -> None:
        settings, repo = get_services()
        fn(settings, repo)
    run.__name__ = fn.__name__.replace("page_", "")
    return run


def main() -> None:
    st.markdown(TABLE_CSS, unsafe_allow_html=True)       # constant stylesheet only; never email-derived content
    PAGES.update({
        "analyse": st.Page(_page(page_analyze), title="Analyse", icon=":material/mail:", default=True),
        "history": st.Page(_page(page_history), title="History", icon=":material/history:"),
        "ip": st.Page(_page(page_ip_locator), title="IP Locator", icon=":material/travel_explore:"),
        "settings": st.Page(_page(page_settings), title="Settings", icon=":material/settings:"),
    })
    nav = st.navigation(list(PAGES.values()), position="top")
    reopen = st.query_params.get("open")                    # set by the theme switch so the open report survives
    if reopen:
        del st.query_params["open"]
        if REF_RE.fullmatch(reopen):
            st.session_state["current"] = reopen
    want = st.session_state.pop("open_page", None)          # set by History ("Open report") and by tests
    if want in PAGES and nav is not PAGES[want]:
        st.switch_page(PAGES[want])
    head, toggle = st.columns([12, 1], vertical_alignment="center")
    with head:
        st.markdown("<div style='font-size:1.35rem;font-weight:700;margin:-6px 0 0 0'>\U0001f3a3 PhishTriage</div>"
                    "<div style='opacity:0.7;font-size:0.85rem;margin-bottom:8px'>Local-first phishing triage. "
                    "A missing result means unknown, not clean.</div>", unsafe_allow_html=True)   # constants only
    with toggle:
        dark = is_dark()
        with st.container(horizontal=True, horizontal_alignment="right"):
            if st.button(":material/light_mode:" if dark else ":material/dark_mode:", type="tertiary", key="theme_toggle",
                         help="Switch to light mode" if dark else "Switch to dark mode"):
                set_theme("Light" if dark else "Dark", st.session_state.get("current"))
    nav.run()


THEME_PATHS = ("/", "/analyze", "/history", "/ip_locator", "/settings")


REF_RE = re.compile(r"PT-\d{8}-[0-9A-F]{6}")


def set_theme(name: str, keep_open: str | None = None) -> None:
    """Streamlit keeps the chosen theme in the browser's localStorage under one key per page path; set it for every
    page of this app and reload. The script is a constant: only "Light" or "Dark" is ever written."""
    assert name in ("Light", "Dark")
    keys = json.dumps([f"stActiveTheme-{p}-v2" for p in THEME_PATHS])
    if keep_open and REF_RE.fullmatch(keep_open):
        st.query_params["open"] = keep_open             # the reload keeps the address, so the report reopens
    components.html(f"""<script>
      const s = window.parent.localStorage;
      for (const k of {keys}) s.setItem(k, JSON.stringify("{name}"));
      setTimeout(() => window.parent.location.reload(), 150);
    </script>""", height=0)


main()
