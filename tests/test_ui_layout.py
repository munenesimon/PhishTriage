"""Layout check in a real browser: no table may be wider than the page column, so nothing is clipped.

Needs Playwright with Chromium (pip install playwright && python -m playwright install chromium); skipped otherwise.
Streamlit's own styles set nowrap on table cells; app.TABLE_CSS must override them at every width.
"""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LONG = "f3111234d156a2b50a1707823f7d0ba8389e49a8b8fb1bf054f55b19db202cfe" * 2
WIDTHS = (400, 560, 1280)


def _browser():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("Playwright is not installed")
    pw = sync_playwright().start()
    try:
        return pw, pw.chromium.launch()
    except Exception as exc:                                    # browser binaries not installed
        pw.stop()
        pytest.skip(f"Chromium is not available for Playwright ({type(exc).__name__})")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def app_url(tmp_path_factory):
    pw, browser = _browser()
    data = tmp_path_factory.mktemp("ui")
    from tests.builders import make
    raw = make([("From", "a@sender.example"), ("To", "me@corp.example"), ("Subject", "wide " + LONG)],
               body=f"Visit https://{'x' * 60}.example/{LONG}\n",
               attachments=[(b"%PDF-1.4 " + LONG.encode(), "application", "pdf", f"{'n' * 150}.pdf")])
    eml = data / "wide.eml"
    eml.write_bytes(raw)
    port = _free_port()
    env = {**os.environ, "PHISHTRIAGE_DATA_DIR": str(data)}
    proc = subprocess.Popen([sys.executable, "-m", "streamlit", "run", str(ROOT / "app.py"), "--server.port", str(port),
                             "--server.address", "127.0.0.1", "--server.headless", "true"], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.5)
        yield url, browser, eml
    finally:
        proc.terminate()
        proc.wait(timeout=20)
        browser.close()
        pw.stop()


@pytest.mark.parametrize("width", WIDTHS)
def test_no_table_is_wider_than_the_page(app_url, width):
    url, browser, eml = app_url
    page = browser.new_page(viewport={"width": width, "height": 2000})
    page.goto(url, wait_until="networkidle")
    page.set_input_files("input[type=file]", str(eml))
    page.wait_for_timeout(1500)
    page.get_by_role("button", name="Analyse", exact=True).click()
    page.get_by_role("tab", name="Findings", exact=True).first.wait_for(timeout=30000)
    checked = 0
    for tab in ("Assessment", "Findings", "Attachments", "Indicators", "Authentication"):
        loc = page.get_by_role("tab", name=tab, exact=True)
        if not loc.count():
            continue
        loc.first.click()
        page.wait_for_timeout(800)
        page.evaluate("""() => document.querySelectorAll('[data-testid="stExpander"] details:not([open]) > summary')
            .forEach(s => { if (s.offsetParent) s.click(); })""")        # tables inside expanders must fit too
        page.wait_for_timeout(600)
        res = page.evaluate("""() => [...document.querySelectorAll('[data-testid="stTable"]')].filter(e => e.offsetParent)
            .map(e => [e.querySelector('table').offsetWidth, e.clientWidth])""")
        for table_w, box_w in res:
            checked += 1
            assert table_w <= box_w + 1, f"{tab} at {width}px: table {table_w}px wider than its {box_w}px column"
    page.close()
    assert checked > 0


def test_short_values_and_headers_do_not_break_mid_word_on_a_wide_screen(app_url):
    """Rule IDs, severities, statuses and column headers stay on one line at desktop width (user report: 'sever ity',
    'medi um', 'SND- 009')."""
    url, browser, eml = app_url
    page = browser.new_page(viewport={"width": 1280, "height": 2000})
    page.goto(url, wait_until="networkidle")
    page.set_input_files("input[type=file]", str(eml))
    page.wait_for_timeout(1500)
    page.get_by_role("button", name="Analyse", exact=True).click()
    page.get_by_role("tab", name="Findings", exact=True).first.wait_for(timeout=30000)
    page.get_by_role("tab", name="Findings", exact=True).first.click()
    page.wait_for_timeout(800)
    res = page.evaluate("""() => {
        const vis = [...document.querySelectorAll('[data-testid="stTable"]')].filter(e => e.offsetParent);
        const lines = el => {               // distinct line positions of the text itself (not of wrapper boxes)
            const tops = new Set(), w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
            for (let t = w.nextNode(); t; t = w.nextNode()) { const r = document.createRange(); r.selectNodeContents(t);
                [...r.getClientRects()].filter(x => x.width > 0).forEach(x => tops.add(Math.round(x.top))); }
            return tops.size; };
        return vis.flatMap(t => [...t.querySelectorAll('td code, th')].map(el => [el.textContent.trim(), lines(el)]));
    }""")
    page.close()
    values = {text for text, _ in res}
    assert {"rule", "severity", "evidence"} <= values and any("-" in v and v[:3].isupper() for v in values)  # IDs
    wrapped = [text for text, n in res if n > 1 and " " not in text]
    assert not wrapped, f"broke mid-word: {wrapped}"
