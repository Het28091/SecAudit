"""HUD regression checks against a synthetic workspace. Optional local axe-core file."""
from pathlib import Path
from tempfile import TemporaryDirectory
import secrets
import sys
import threading

from browser_3f import (Destination, create_app, exercise, expect, generate_password_hash,
                        make_server, sync_playwright)


def check(page, out, axe=None):
    errors = []

    def snapshot(name):
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), name
        unnamed = page.locator("button,a[href]").evaluate_all("""els => els.filter(el =>
          el.offsetWidth && !/[a-z0-9]/i.test(el.textContent) && !el.ariaLabel).length""")
        assert not unnamed, name
        if axe:
            page.evaluate(axe)
            failures = page.evaluate("""async () => {
              const report = await axe.run({runOnly: {type: 'rule',
                  values: ['color-contrast', 'button-name', 'link-name']}});
              return report.violations.flatMap(v => v.nodes.map(n => [v.id,n.target,n.failureSummary]));
            }""")
            if failures:
                errors.append((name, failures[:4]))
        page.screenshot(path=out / (name + ".png"), full_page=True)

    def icon():
        expect(page.locator('link[rel=icon]')).to_have_attribute("href", "/static/favicon.svg")
        assert page.evaluate("""async () => {
            const image = new Image();
            image.src = document.querySelector('link[rel=icon]').href;
            await image.decode();
            return image.naturalWidth > 0;
        }""")

    page.goto("http://127.0.0.1:8090/?project=1")
    page.select_option("#theme", "Dark")
    page.emulate_media(reduced_motion="no-preference")
    dot = "getComputedStyle(document.querySelector('.account small'),'::before').animationName"
    assert page.evaluate(dot) == "blink"
    assert page.evaluate("getComputedStyle(document.querySelector('.account small')).animationName") == "none"
    page.emulate_media(reduced_motion="reduce")
    assert page.evaluate(dot) == "none"
    home_link = page.locator("nav a").first
    page.keyboard.press("Tab")
    page.keyboard.press("Home")
    home_link.focus()
    assert home_link.evaluate("a => a.matches(':focus-visible') && getComputedStyle(a).outlineWidth === '2px'")
    home_link.blur()
    page.evaluate("window.scrollTo(0,0)")
    icon()
    for label in ("Home", "Results", "Coverage", "History", "Settings", "Upload", "Reports"):
        page.locator("nav a").filter(has_text=label).click()
        if label == "Upload" and page.locator(".chooser").count():
            page.locator(".chooser a").first.click()
        for theme in ("Light", "Dark"):
            page.select_option("#theme", theme)
            snapshot(label + "-" + theme)
        if label in ("Home", "Results", "Coverage"):
            page.set_viewport_size({"width": 390, "height": 844})
            snapshot(label + "-mobile")
            page.set_viewport_size({"width": 1360, "height": 900})
    page.locator("select[name=project]").select_option("1")
    page.get_by_role("button", name="Print / Save as PDF").click()
    expect(page.locator(".cover")).to_contain_text("Observation only")
    icon()
    snapshot("report")
    page.locator(".cover").screenshot(path=out / "cover.png")
    assert not errors, errors


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(exist_ok=True, parents=True)
    axe = Path(sys.argv[2]).read_text(encoding="utf-8") if len(sys.argv) > 2 else None
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        password = secrets.token_hex(16)
        dest = Destination()
        app = create_app(Path(tmp) / "fixture.db", secrets.token_bytes(32),
                         generate_password_hash(password), dest, secrets.token_bytes(32))
        server = make_server("127.0.0.1", 8090, app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            browser = pw.chromium.launch()
            page = browser.new_page(viewport={"width": 1360, "height": 900})
            page.set_default_timeout(6000)
            exercise(page, password, out, dest)
            check(page, out, axe)
            print(browser.version, "PASS HUD, accessible controls, favicon, motion, focus, mobile and report")
            browser.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
