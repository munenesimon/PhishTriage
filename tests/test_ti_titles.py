"""Two providers flagging the same IP produce two score rows that share rule and evidence; each keeps its own title."""
from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.context import load_rules
from engine.risk_scoring import score


def _ti(provider, name):
    return Finding("TI-002", Category.PROVIDER, Severity.MEDIUM, f"{name} rates this ip as suspicious", "x",
                   "ip:93.99.104.210", EvidenceStatus.VERIFIED, {"provider": provider}, signal_group="ti:ip:93.99.104.210")


def test_each_score_row_keeps_its_own_providers_title():
    out = score([_ti("abuseipdb", "AbuseIPDB"), _ti("virustotal", "VirusTotal")], load_rules())
    titles = {c["title"] for c in out["contributions"]}
    assert titles == {"AbuseIPDB rates this ip as suspicious", "VirusTotal rates this ip as suspicious"}
