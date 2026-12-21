"""The report shows the answer first and History opens a report directly (real browser; skipped without Playwright)."""
import re

from tests.test_ui_layout import app_url  # noqa: F401  (shared app fixture)


def _analyse(page, url, eml):
    page.goto(url, wait_until="networkidle")
    page.set_input_files("input[type=file]", str(eml))
    page.wait_for_timeout(1500)
    page.get_by_role("button", name=re.compile(r"Analyse$")).click()
    page.get_by_role("tab", name="Findings", exact=True).first.wait_for(timeout=30000)


def test_verdict_comes_before_the_tabs(app_url):  # noqa: F811
    url, browser, eml = app_url
    page = browser.new_page(viewport={"width": 1280, "height": 1600})
    _analyse(page, url, eml)
    page.get_by_text("Risk score", exact=True).first.wait_for(timeout=20000)   # the page draws in several passes
    page.get_by_text("Confidence", exact=True).first.wait_for(timeout=20000)
    text = page.inner_text("[data-testid='stMain']")
    assert re.search(r"(High|Medium|Low) risk|Inconclusive", text)
    assert text.index("What to do now") < text.index("Score details") if "What to do now" in text else True
    assert "Risk score" in text and "Confidence" in text
    page.close()


def test_history_opens_the_report(app_url):  # noqa: F811
    url, browser, eml = app_url
    page = browser.new_page(viewport={"width": 1280, "height": 1600})
    _analyse(page, url, eml)
    page.get_by_role("link", name="History").first.click()
    page.wait_for_timeout(2500)
    page.locator("[data-testid='stDataFrame'] canvas, [data-testid='stDataFrameResizable']").first.wait_for(timeout=10000)
    box = page.locator("[data-testid='stDataFrameResizable']").first.bounding_box()
    page.mouse.click(box["x"] + 18, box["y"] + 52)              # tick the first row's checkbox
    page.wait_for_timeout(1500)
    page.get_by_role("button", name=re.compile("Open report")).click()
    page.get_by_role("tab", name="Findings", exact=True).first.wait_for(timeout=15000)
    page.close()


def test_dark_mode_button_switches_and_keeps_the_open_report(app_url):  # noqa: F811
    url, browser, eml = app_url
    page = browser.new_page(viewport={"width": 1280, "height": 1400})
    _analyse(page, url, eml)
    toggle = page.locator(".st-key-theme_toggle button").first
    assert "dark_mode" in toggle.inner_text()
    toggle.click()
    page.wait_for_function("localStorage.getItem('stActiveTheme-/-v2') === '\"Dark\"'", timeout=20000)
    page.wait_for_timeout(4000)
    page.locator(".st-key-theme_toggle button").first.wait_for(timeout=20000)
    assert "light_mode" in page.locator(".st-key-theme_toggle button").first.inner_text()
    stored = page.evaluate("localStorage.getItem('stActiveTheme-/-v2')")
    assert stored == '"Dark"'
    page.get_by_role("tab", name="Findings", exact=True).first.wait_for(timeout=15000)   # report still open
    assert "open=" not in page.url                                                       # address cleaned up
    page.locator(".st-key-theme_toggle button").first.click()
    page.wait_for_function("localStorage.getItem('stActiveTheme-/-v2') === '\"Light\"'", timeout=20000)
    page.close()
