"""Standalone Chromium smoke test. Isolated local SQLite fixture, no Dojo connection."""
import json
import secrets
import sqlite3
import sys
import threading
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright, expect
from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app
from dojo import DojoError, Rejected


class FixtureDojo:
    def __init__(self):
        self.attempts = 0
        self.created = []

    def project_product(self):
        self.attempts += 1
        if self.attempts == 1:
            raise DojoError
        return 1

    def create_engagement(self, product, marker):
        if self.attempts == 2:
            raise Rejected
        self.created.append(marker)
        return len(self.created)


def exercise(page, output, password, db):
    def snap(name):
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        page.screenshot(path=str(output / (name + '.png')), full_page=not page.locator("dialog[open]").count())

    def button(name):
        page.get_by_role("button", name=name, exact=True).click()

    def theme(name):
        # The scope save reloads the page. Wait for the deferred theme script.
        page.wait_for_selector("html[data-theme]", state="attached")
        page.locator("#theme").select_option(name)
        expect(page.locator("html")).to_have_attribute("data-theme", name)
        return page.locator("body").evaluate("e => getComputedStyle(e).backgroundColor")

    page.goto("http://127.0.0.1:8090/")
    light = theme("Light")
    snap("01-login")
    page.fill("#password", "incorrect")
    page.press("#password", "Enter")
    expect(page.get_by_role("alert")).to_contain_text("Incorrect")
    page.fill("#password", password)
    page.press("#password", "Enter")
    expect(page.get_by_text("Create your first project")).to_be_visible()
    button("+ New project")
    page.fill("#name", "Juniper Library")
    expect(page.locator("#engagement")).to_have_count(0)
    page.check("#test")
    snap("02-new-project")
    button("Next")
    page.fill("#allow", "*.example.test\n192.0.2.10\n198.51.100.0/28")
    page.fill("#exclude", "private.example.test")
    snap("03-define-scope")
    button("Create project")
    expect(page.locator("dialog [role=alert]")).to_contain_text("Cannot reach DefectDojo")
    snap("08-offline")
    button("Create project")
    expect(page.locator("dialog [role=alert]")).to_contain_text("declined")
    assert page.request.get("http://127.0.0.1:8090/projects").json()["projects"] == []
    button("Create project")
    expect(page.locator("#switch option")).to_have_text("Juniper Library · Test")
    expect(page.locator("#allowList")).to_contain_text("192.0.2.10")
    # Local, synthetic revisions only, to exercise the Home summary.
    with closing(sqlite3.connect(db)) as con, con:
        for i,(tool, name, path, level) in enumerate([
            ("trivy", "CVE-2099-9003", "app/packages.lock", "High"),
            ("zap-xml", "Review the cache policy", "/login", "Medium"),
            ("semgrep", "Check form validation", "src/forms.py", "Low")
        ]):
            info = dict(tool=tool, observations=[dict(identity=str(i), index=0, version="v1")],
                        details=[dict(name=name, path=path, severity=level)],
                        evidence=[dict(asset="192.0.2.10", scope=["Sample check"])])
            con.execute("INSERT INTO uploads(project,metadata,state) VALUES(1,?,'Imported')",
                        (json.dumps(info),))
    page.reload()
    expect(page.get_by_text("CVE-2099-9003")).to_be_visible()
    snap("04-home-light")
    button("Edit scope")
    page.fill("#allow", "*.example.test\n192.0.2.10\n198.51.100.0/29")
    page.fill("#exclude", "private.example.test, 198.51.100.3")
    button("Review changes")
    expect(page.locator("#changes")).to_contain_text("Remove allowed rule")
    snap("05-review-scope")
    button("Save changes")
    expect(page.locator("#excludeList")).to_contain_text("198.51.100.3")
    dark = theme("Dark")
    assert light != dark
    page.reload()
    expect(page.locator("#theme")).to_have_value("Dark")
    expect(page.locator("#allowList")).to_contain_text("198.51.100.0/29")
    expect(page.locator("#allowList")).not_to_contain_text("/28")
    snap("06-home-dark")
    page.set_viewport_size({"width":390, "height":844})
    snap("07-mobile")
    button("Edit scope")
    page.fill("#allow","invalid")
    button("Review changes")
    button("Save changes")
    expect(page.locator("#project [role=alert]")).to_contain_text("valid domains")
    button("Cancel")
    assert theme("Light") == light
    button("+ New project")
    page.fill("#name", "Reading Room")
    button("Next")
    expect(page.locator("#allow")).to_have_value("")
    page.fill("#allow", "reading.example.test")
    button("Create project")
    expect(page.locator("#switch")).to_have_value("2")
    page.select_option("#switch", "1")
    expect(page.locator("#allowList")).to_contain_text("/29")
    page.emulate_media(color_scheme="dark")
    assert theme("System") == dark
    button("Sign out")
    expect(page.locator("#password")).to_be_visible()
    assert page.request.get("http://127.0.0.1:8090/projects").status == 401


if __name__ == "__main__":
    output = Path(sys.argv[1])
    output.mkdir(exist_ok=True, parents=True)
    password = secrets.token_urlsafe(24)
    with TemporaryDirectory() as folder, sync_playwright() as pw:
        db = Path(folder) / "fixture.db"
        dojo = FixtureDojo()
        app = create_app(db, secrets.token_bytes(32), generate_password_hash(password),
                         dojo, secrets.token_bytes(32))
        server = make_server("127.0.0.1", 8090, app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            browser = pw.chromium.launch(executable_path=sys.argv[2] if len(sys.argv)>2 else None)
            print("Chromium", browser.version)
            page = browser.new_page(viewport={"width":1360,"height":860}, color_scheme="light")
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            exercise(page, output, password, db)
            assert len(set(dojo.created)) == len(dojo.created) == 2
            assert not errors, errors
            browser.close()
            print("PASS login, project, scope edit, themes, mobile, validation, logout")
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
