"""Isolated browser checks for owner settings, exports and print layout."""
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import threading
from contextlib import closing
from tempfile import TemporaryDirectory

from browser_3b import create_app, expect, generate_password_hash, make_server, sync_playwright
from browser_3d import Destination
from preferences import sample


def exercise(page,password,out,db,dest):
    base = "http://127.0.0.1:8090"
    sample(db)
    dest.offline = True
    page.goto(base)
    page.fill("#password", password)
    page.press("#password","Enter")
    page.click('a[href="/settings"]')
    expect(page.locator("#health")).to_contain_text("Offline")
    page.screenshot(path=out/"settings.png",full_page=True)
    page.on("dialog", lambda d: d.accept())
    for label,expected in [("Hide selected","Hidden"),("Restore selected","Visible")]:
        page.check(".visibility input")
        page.get_by_text(label,exact=True).click()
        expect(page.locator(".visibility label")).to_contain_text(expected)
    page.click('a[href="/reports"]')
    page.select_option('[name=project]',"1")
    page.select_option("#theme","Dark")
    page.screenshot(path=out/"builder.png",full_page=True)
    with page.expect_download() as dl:
        page.get_by_text("Download HTML").click()
    dl.value.save_as(out/"report.html")
    offline = page.context.browser.new_page(offline=True)
    offline.goto((out/"report.html").resolve().as_uri())
    expect(offline.locator(".coverage strong")).to_have_count(5)
    expect(offline.locator(".note.pending")).to_have_css("color", "rgb(113, 55, 2)")
    assert offline.locator("body").evaluate("el => getComputedStyle(el).fontFamily.includes('Segoe UI')")
    assert not offline.evaluate("performance.getEntriesByType('resource').length")
    offline.close()
    page.get_by_text("Print / Save as PDF").click()
    expect(page.locator(".cover")).to_contain_text("Unresolved imports · 1")
    expect(page.locator("body")).to_contain_text("HTTPS service")
    expect(page.locator(".cover ol li")).to_have_count(1)
    expect(page.locator("table tbody tr")).to_have_count(7)
    for asset in ("192.0.2.1", "demo.example.test"):
        zap = page.locator("tbody tr").filter(has_text=asset).filter(has_text="ZAP")
        expect(zap).to_contain_text("Not tested")
    expect(page.locator("article").first).to_contain_text("Next step")
    expect(page.locator("article").first).to_contain_text("observation")
    assert page.evaluate("getComputedStyle(document.body).maxWidth") == "870px"
    page.emulate_media(media="print")
    expect(page.locator("body")).to_have_css("background-color", "rgb(255, 255, 255)")
    expect(page.locator(".coverage strong").first).to_have_css("color", "rgb(6, 58, 152)")
    assert page.evaluate("Array.from(document.querySelectorAll('*')).every(el => getComputedStyle(el).backdropFilter === 'none')")
    page.pdf(path=out/"full.pdf",prefer_css_page_size=True,print_background=True)
    page.emulate_media(media="screen")
    page.go_back()
    page.select_option('[name=project]',"2")
    page.select_option("#preset","Executive summary")
    page.get_by_text("Print / Save as PDF").click()
    expect(page.locator(".cover")).to_contain_text("Unresolved imports · 0")
    expect(page.locator(".cover")).to_contain_text("Finding details")
    expect(page.locator(".cover")).to_contain_text("No open findings need action.")
    page.pdf(path=out/"summary.pdf",prefer_css_page_size=True)
    with closing(sqlite3.connect(db)) as con, con:
        data = dict(tool="semgrep", details=[dict(rule="Example "+str(n), path="src/demo.py",
            line=n, severity="WARNING", fix="Validate this value.") for n in range(1,3001)])
        con.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Imported',?)",(json.dumps(data),))
    page.goto(base+"/reports/export?project=1&include=findings")
    expect(page.locator(".cover")).to_contain_text("Local findings · 3001")
    expect(page.locator(".cover ol li")).to_have_count(3)
    page.pdf(path=out/"large.pdf",prefer_css_page_size=True)
    page.goto(base+"/settings")
    new = secrets.token_hex(16)
    for name,value in [("current",password),("new",new),("repeat",new)]:
        page.fill('[name='+name+']',value)
    page.click("#change button")
    expect(page.locator("#password")).to_be_visible()
    page.fill("#password",new)
    page.press("#password","Enter")
    expect(page.locator("#logout")).to_be_visible()
    assert not dest.writes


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
            print(browser.version,"PASS settings, hide/restore, password, HTML and three print layouts")
            browser.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
