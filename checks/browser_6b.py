"""Disconnected Chromium exercise for the folder preview and the explicit send gate."""
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
import sys
import threading
from tempfile import TemporaryDirectory
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright
from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app
from browser_3b import Destination
import inbox
import report_setup
from test_app import BASE, HEADERS, PROJECT, XML


def exercise(browser, folder, password, dest):
    ctx = browser.new_context()
    page = ctx.new_page()
    page.goto(BASE)
    page.fill("#password", password)
    page.press("#password", "Enter")
    expect(page.locator("#new")).to_be_visible()
    day = datetime.now(timezone.utc).date().isoformat()
    for path, body in [
        ("/projects", {**PROJECT, "allow": ["127.0.0.1"]}),
        ("/settings/report-folder", dict(path="D:/Reports", minutes=1, revision=0)),
    ]:
        assert page.request.post(BASE+path, headers=HEADERS, data=body).ok
    page.goto(BASE+"/?project=1")
    page.click("#record-access")
    target = page.get_by_label("Exact domain or IP address")
    target.fill("192.0.2.8")
    page.fill("#authorize [name=day]", day)
    page.check("#authorize [name=confirmed]")
    save = page.get_by_role("button", name="Save authorization")
    save.click()
    expect(page.locator("#authorize [role=alert]")).to_contain_text("Explicit exclusion")
    target.fill("127.0.0.1")
    save.click()
    expect(page.locator("#authorize")).to_be_hidden()
    page.on("dialog", lambda dialog: dialog.accept())
    page.click("[data-operation=start]")
    expect(page.locator("[data-operation=stop]")).to_be_visible()
    page.close()
    report = XML.replace(b"192.0.2.1", b"127.0.0.1").replace(
        b'name="web.example.test"', b'type="PTR" name="localhost"')
    (folder/"sample.xml").write_bytes(report)
    page = ctx.new_page()
    page.goto(BASE+"/?project=1")
    expect(page.locator("#report-jobs")).to_contain_text("Completed", timeout=14000)
    page.click("#report-jobs a")
    expect(page.locator("#confirm")).to_be_enabled()
    for key, value in zip(("accepted", "excluded", "rejected"), ("1", "1", "0")):
        expect(page.locator("#"+key)).to_have_text(value)
    page.click("#cancel")
    page.click("#report-jobs a")
    expect(page.locator("#confirm")).to_be_enabled()
    assert not dest.calls and not dest.sent
    page.click("#confirm")
    expect(page.locator("#headingUpload")).to_have_text("Import complete")
    assert len(dest.sent) == 1 and b"SECRET" not in dest.sent[0]
    page.goto(BASE+"/?project=1")
    expect(page.locator("#report-jobs")).to_contain_text("Imported")
    assert (folder/"sample.xml").read_bytes() == report
    print(browser.version, "PASS, 0 destination calls before confirmation, 1 synthetic write after")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        directory = Path(tmp)/"inbox"
        directory.mkdir()
        db = Path(tmp)/"local.db"
        dest = Destination()
        password = secrets.token_hex(16)
        app = create_app(db, secrets.token_bytes(32), generate_password_hash(password),
                         dest, secrets.token_bytes(32))
        server = make_server("127.0.0.1", 8090, app, threaded=True)
        with (patch.object(report_setup, "INBOX", directory),
              patch.object(report_setup, "accessible", return_value=True),
              patch.dict(os.environ, SECAUDIT_REPORT_DIR="D:/Reports")):
            worker = inbox.Worker(app, db, interval=0.2)
            processing = threading.Thread(target=worker.run, daemon=True)
            processing.start()
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                browser = pw.chromium.launch()
                exercise(browser, directory, password, dest)
                browser.close()
            finally:
                worker.closed.set()
                processing.join()
                server.shutdown()
                server.server_close()
