"""Isolated browser exercise using only synthetic reports."""
from pathlib import Path
import json
import secrets
import sys
import threading
from tempfile import TemporaryDirectory

from browser_3b import Destination, NMAP_FULL, cases, create_app, expect, generate_password_hash, make_server, sync_playwright


class Adapter(Destination):
    def read(self, test, engagement):
        n = 5 if b"<nmaprun" in self.sent[-1] else 1
        return {"total": n, "findings": [{"id": i+1} for i in range(n)]}


def exercise(page, password, out):
    base = "http://127.0.0.1:8090"

    def snap(name):
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.screenshot(path=str(out / (name+".png")), full_page=True)

    def upload(raw):
        page.goto(base+"/?project=1&view=upload")
        page.set_input_files("#file", {"name":"example.data", "mimeType":"application/octet-stream", "buffer":raw})
        page.click("#confirm")
        expect(page.locator("#success")).to_be_visible()

    def decide(action, reason):
        page.select_option("#action", action)
        page.fill("#reason", reason)
        page.check("#agree")
        with page.expect_navigation():
            page.click("#decision button")
        expect(page.get_by_text(reason, exact=True)).to_be_visible()

    page.goto(base)
    page.fill("#password", password)
    page.press("#password", "Enter")
    expect(page.locator("#new")).to_be_visible()
    assert page.request.post(base+"/projects",headers={"Origin":base,"X-SecAudit":"1"},
        data={"name":"Juniper Library","engagement":9,"allow":["*.example.test","192.0.2.0/24"]}).ok
    nmap = NMAP_FULL.replace(b"</ports>", b"".join(
        f'<port protocol="tcp" portid="{n}"><state state="open"/></port>'.encode()
        for n in (22, 80, 8443, 8080)) + b"</ports>").replace(b'numservices="3" services="80,443,8080"',
        b'numservices="5" services="22,80,443,8080,8443"').replace(
        b'<extraports state="closed" count="2"><extrareasons reason="resets" count="2"/></extraports>', b'')
    upload(nmap)
    expect(page.locator("#saved")).to_have_text("1")
    expect(page.locator("#returned")).to_have_text("5")
    snap("01-success")
    page.click("#viewResults")
    expect(page.locator(".finding")).to_have_count(5)
    samples = {k:r for k,r,_ in cases()}
    for k in ("trivy","zap-xml"):
        upload(samples[k])
    data = json.loads(samples["semgrep"])
    extra = data["results"][0]["extra"]
    extra.update(message="The form accepts input without a length limit.",fix="Set the maximum length in the form validator.")
    upload(json.dumps(data).encode())
    page.click("#viewResults")
    expect(page.locator(".finding")).to_have_count(1)
    page.click(".finding")
    decide("Mark fixed", "Validation added in change 42")
    extra.update(severity="ERROR", fix="Enforce the length limit on the server too.")
    upload(json.dumps(data).encode())
    page.goto(base+"/results")
    expect(page.locator(".finding")).to_have_count(8)
    expect(page.locator(".finding").filter(has_text="Review needed")).to_have_count(1)
    snap("02-results")
    page.fill("[name=q]", "forms.py")
    page.click("#filters button")
    expect(page.locator(".finding")).to_have_count(1)
    page.click(".finding")
    expect(page.locator(".notice")).to_contain_text("Reported again")
    page.select_option("#theme","Dark")
    snap("03-review")
    decide("Reopen", "The revised observation needs another check")
    expect(page.locator(".notice")).to_have_count(0)
    page.set_viewport_size({"width":390,"height":844})
    page.goto(base+"/results?project=1")
    snap("04-mobile")


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as folder, sync_playwright() as pw:
        password = secrets.token_hex(16)
        app = create_app(Path(folder)/"fixture.db", secrets.token_bytes(32),
                         generate_password_hash(password), Adapter(), secrets.token_bytes(32))
        server = make_server("127.0.0.1", 8090, app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            browser = pw.chromium.launch(executable_path=sys.argv[2] if len(sys.argv)>2 else None)
            page = browser.new_page(viewport={"width":1360,"height":900}, color_scheme="light")
            errors = []
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.set_default_timeout(7000)
            exercise(page, password, out)
            assert not errors, errors
            print(browser.version, "PASS success, results, filter, decision, reappearance, reopening and mobile")
            browser.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
