"""Chromium checks with an isolated database, no remote service."""
import json
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from browser_3b import create_app, expect, generate_password_hash, make_server, sync_playwright
from dojo import DojoError
from test_evidence import report
from test_local_fields import cases


class Destination:
    offline = False
    writes = 0
    attempt = None

    def project_product(self):
        if self.offline:
            raise DojoError
        return 1

    def request(self, method, path):
        assert method == "GET" and path == "engagements/9/"
        return {"id": 9}

    def send(self, engagement, payload, **options):
        self.attempt = options["attempt"]
        self.writes += 1
        return self.writes

    def read(self, test, engagement):
        if test == 5:
            raise DojoError
        return {"total": 1, "findings": [{"id": test}]}

    def pages(self, path, query):
        if self.offline:
            raise DojoError
        if path == "tests/":
            return [dict(id=5, scan_type="Semgrep JSON Report", engagement=9, title=self.attempt)]
        return [dict(id=42, test=5, active=True)]


def exercise(page, password, out, db, dest):
    base = "http://127.0.0.1:8090"

    def snap(name):
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.screenshot(path=str(out / (name+".png")), full_page=True)

    def upload(raw, interrupted=False):
        page.goto(base+"/?project=1&view=upload")
        page.set_input_files("#file", {"name":"example.data","mimeType":"application/octet-stream","buffer":raw})
        page.click("#confirm")
        if interrupted:
            expect(page.locator("#problem")).to_contain_text("unconfirmed")
        else:
            expect(page.locator("#success")).to_be_visible()

    page.goto(base)
    page.fill("#password", password)
    page.press("#password","Enter")
    expect(page.locator("#new")).to_be_visible()
    assert page.request.post(base+"/projects",headers={"Origin":base,"X-SecAudit":"1"},
        data={"name":"Juniper Library","engagement":9,"allow":["*.example.test","192.0.2.0/24","127.0.0.1"]}).ok
    with closing(sqlite3.connect(db)) as con, con:
        con.execute("INSERT INTO uploads(project,metadata,state) VALUES(1,?,'Imported')",
                    (json.dumps(dict(tool="Nmap",accepted=1,excluded=[])),))
    page.goto(base+"/results")
    page.click('nav a[href="/choose-project"]')
    expect(page.get_by_text("Choose a project")).to_be_visible()
    snap("01-picker")
    page.click(".chooser a")
    expect(page.locator("#choose")).to_be_visible()
    upload(report().replace(b'192.0.2.1',b'127.0.0.1').replace(b'</port>',
        b'<service name="https" method="table" conf="3"/></port>',1))
    page.click("#viewResults")
    page.click(".finding")
    expect(page.locator("#action")).to_have_value("")
    expect(page.get_by_text("Unknown service",exact=False).first).to_be_visible()
    expect(page.locator("main")).to_contain_text("loopback")
    snap("02-service")
    upload(report("error"))
    upload(report().replace(b'192.0.2.1',b'192.0.2.2').replace(b'total="1"',b'total="2"'))
    samples = {k:r for k,r,_ in cases()}
    upload(samples["zap-xml"])
    upload(samples["semgrep"], True)
    page.goto(base+"/history?project=1")
    page.locator("summary").last.click()
    expect(page.get_by_text("This older import",exact=False)).to_be_visible()
    snap("03-history")
    page.locator("summary").last.click()
    page.locator("summary").first.click()
    page.click(".inspect")
    expect(page.locator(".response")).to_contain_text("Findings received: 1")
    page.select_option(".recovery select","link")
    page.check(".recovery input")
    snap("04-recovery")
    page.click(".recovery form button")
    expect(page.get_by_text("Linked to existing test",exact=False)).to_be_visible()
    assert dest.writes == 5
    page.goto(base+"/coverage?project=1&tool=Nmap")
    page.locator("summary").first.click()
    # Two unmatched assets retain Unknown because the legacy Nmap scope is missing.
    expect(page.locator(".bands strong")).to_have_text(["1","1","1","4","28"])
    snap("05-coverage")
    page.goto(base+"/coverage?project=1&tool=ZAP&status=Unknown")
    page.locator("summary").first.click()
    page.fill('.attest input[type=datetime-local]',time.strftime("%Y-%m-%dT%H:%M",time.localtime(time.time()-120)))
    page.check(".attest input[type=checkbox]")
    with page.expect_navigation():
        page.click(".attest button")
    dest.offline=True
    page.goto(base+"/coverage?project=1&tool=ZAP&status=Tested")
    expect(page.locator("#offline")).to_be_visible()
    expect(page.locator("summary")).to_contain_text("Confirmed by you")
    page.select_option("#theme","Dark")
    page.locator("summary").first.click()
    snap("06-confirmed")
    page.set_viewport_size({"width":390,"height":844})
    page.goto(base+"/history?project=1")
    expect(page.locator("#offline")).to_be_visible()
    snap("07-mobile")


if __name__=="__main__":
    out=Path(sys.argv[1])
    out.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as folder, sync_playwright() as pw:
        db=Path(folder)/"fixture.db"
        password=secrets.token_hex(16)
        dest=Destination()
        app=create_app(db,secrets.token_bytes(32),generate_password_hash(password),dest,secrets.token_bytes(32))
        server=make_server("127.0.0.1",8090,app,threaded=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            browser=pw.chromium.launch(executable_path=sys.argv[2] if len(sys.argv)>2 else None)
            page=browser.new_page(viewport={"width":1360,"height":900},color_scheme="light")
            errors=[]
            page.on("pageerror",lambda err:errors.append(str(err)))
            page.set_default_timeout(6000)
            exercise(page,password,out,db,dest)
            assert not errors,errors
            print(browser.version,"PASS history, coverage, recovery, picker, offline, mobile and service labels")
            browser.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
