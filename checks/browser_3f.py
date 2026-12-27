"""First-run Chromium walkthrough. All report data and the destination are synthetic."""
from pathlib import Path
import json
import secrets
import sys
import threading
import sqlite3
import tracemalloc
import time
from contextlib import closing
from tempfile import TemporaryDirectory

from browser_3b import create_app, expect, generate_password_hash, make_server, sync_playwright
from browser_3d import Destination as Synthetic
from fixtures_b import NMAP_FULL
from test_local_fields import cases


class Destination(Synthetic):
    def create_engagement(self, product, marker):
        assert product == 1
        return 9

    def send(self, engagement, payload, **kwargs):
        assert not any(x in payload for x in (b"PRIVATE_COOKIE", b"PRIVATE_BODY", b"PRIVATE_ARGS"))
        return super().send(engagement, payload, **kwargs)

    def read(self, test, engagement):
        count = 2 if test == 3 else 1
        return {"total":count,"findings":[{"id":n} for n in range(count)]}


def exercise(page, password, out, dest):
    def snap(label):
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), label
        page.screenshot(path=out/(label+".png"),full_page=True)

    def menu(label):
        page.locator("nav a").filter(has_text=label).click()

    page.goto("http://127.0.0.1:8090/")
    page.fill("#password",password)
    page.press("#password","Enter")
    expect(page.locator("#new")).to_be_visible()
    snap("01-home")
    page.focus("#new")
    page.keyboard.press("Enter")
    page.fill("#name","Juniper Library")
    page.click("#continue")
    page.fill("#allow","https://a.example.test/login")
    page.click("#continue")
    expect(page.locator("dialog [role=alert]")).to_contain_text("without the scheme")
    page.fill("#allow","a.example.test\nlibrary.example.test\n192.0.2.7")
    page.fill("#exclude","private.example.test")
    page.click("#back")
    page.click("#continue")
    snap("02-scope")
    page.click("#continue")
    expect(page.locator("#switch")).to_contain_text("Juniper Library")
    samples = {k:v for k,v,_ in cases()}
    example = json.loads(samples["nuclei-json"])[0]
    alerts = [dict(example, **{"matched-at":"https://a.example.test/"+p}) for p in ("catalog","hours")]
    reports = [("Nmap.xml",NMAP_FULL,1),("ZAP.xml",samples["zap-xml"],1),
               ("Nuclei.json",json.dumps(alerts).encode(),2)]
    for i,(name,raw,n) in enumerate(reports):
        menu("Upload")
        expect(page.locator("#choose")).to_be_enabled()
        with page.expect_file_chooser() as chooser:
            page.click("#choose")
        filename = ("long-example-"*15 if i==0 else "")+name
        chooser.value.set_files(dict(name=filename,mimeType="application/octet-stream",buffer=raw))
        expect(page.locator("#accepted")).to_have_text(str(n))
        for field in ("excluded","rejected"):
            expect(page.locator("#"+field)).to_have_text("0")
        assert dest.writes==i
        snap("0"+str(i+3)+"-"+name.split(".")[0])
        page.click("#confirm")
        expect(page.locator("#returned")).to_have_text(str(n))
        page.click("#viewResults")
        expect(page.locator(".finding")).to_have_count(n)
    menu("Results")
    expect(page.locator(".finding")).to_have_count(4)
    snap("06-results")
    page.locator(".finding").filter(has_text="catalog").click()
    page.select_option("#action","Override priority")
    page.select_option("#rank","High")
    page.fill("#reason","Reviewed in ticket 42")
    page.check("#agree")
    page.click("#decision button")
    expect(page.get_by_text("Reviewed in ticket 42",exact=True)).to_be_visible()
    menu("Coverage")
    expect(page.locator("summary")).not_to_have_count(0)
    snap("07-coverage")
    menu("Reports")
    expect(page.get_by_role("combobox",name="Finding layout")).to_be_visible()
    page.select_option("#theme","Dark")
    page.set_viewport_size({"width":390,"height":844})
    snap("08-mobile")
    page.set_viewport_size({"width":1360,"height":900})
    snap("09-reports")
    page.get_by_role("button",name="Print / Save as PDF").click()
    expect(page.locator(".cover")).to_contain_text("1 open item not shown here.")
    expect(page.locator(".occurrences tbody tr")).to_have_count(2)
    expect(page.locator(".occurrences")).to_contain_text("High")
    assert "PRIVATE_" not in page.content()
    page.evaluate("window.print=()=>{document.title='Print requested'}")
    page.click("#print")
    expect(page).to_have_title("Print requested")
    page.pdf(path=out/"walkthrough.pdf",prefer_css_page_size=True,print_background=True)
    page.locator(".occurrences a").first.click()
    expect(page.locator("#decision")).to_be_visible()
    assert dest.writes==3
    print("PASS first run, Nmap, ZAP, Nuclei, decision, coverage, grouping, PDF, review link")


def benchmark(page, db, out):
    # Compare the same synthetic report in both layouts. Only the app process is traced.
    with closing(sqlite3.connect(db)) as con, con:
        data = dict(tool="semgrep", accepted=3000, returned_count=3000, excluded=[], rejected=[],
            details=[dict(rule="Example rule",path="src/forms.py",line=i,severity="WARNING",
                          fix="Check the form length.") for i in range(1,3001)],
            evidence=[dict(asset="src/forms.py",scope=["Example rule · lines 1–3000"])])
        con.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Imported',?)",(json.dumps(data),))
    for layout in ("individual","grouped"):
        tracemalloc.start()
        started = time.perf_counter()
        page.goto("http://127.0.0.1:8090/reports/export?project=1&include=findings&layout="+layout)
        elapsed = time.perf_counter()-started
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        expect(page.locator(".cover")).to_contain_text("Local findings · 3004")
        expect(page.locator(".cover")).to_contain_text("3001 open items not shown here.")
        if layout=="grouped":
            expect(page.locator(".occurrences tbody tr")).to_have_count(3002)
            expect(page.locator(".occurrences a")).to_have_count(3002)
        else:
            expect(page.locator("article")).to_have_count(3004)
        pdf = page.pdf(path=out/(layout+".pdf"),prefer_css_page_size=True)
        print(layout,"browser load",round(elapsed,2),"s, peak traced",round(peak/1048576,2),
              "MiB, including PDF",round(time.perf_counter()-started,2),"s, PDF",len(pdf),"bytes")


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
            exercise(page,password,out,dest)
            benchmark(page,db,out)
            assert not errors,errors
            print(browser.version,"PASS Stage 3F walkthrough")
            browser.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
