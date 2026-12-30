"""Glass regression checks against a synthetic workspace. Optional local axe-core file."""
from pathlib import Path
from tempfile import TemporaryDirectory
import secrets
import sys
import threading

from browser_3f import (Destination, create_app, exercise, expect, generate_password_hash,
                        make_server, sync_playwright)


def contrast(page, name, picker=False):
    """Measure text against composited backgrounds at CSS pixel resolution."""
    import base64
    boxes = page.evaluate("""picker => {
      const boxes = [], range = document.createRange();
      function add(el, rect, color, inset=0) {
        if (!rect.width || !rect.height || color.endsWith(', 0)')) return;
        boxes.push([el.tagName, color, rect.x+scrollX+inset, rect.y+scrollY+inset,
                    rect.width-inset*2,rect.height-inset*2]);
      }
      const walker = document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
      while (walker.nextNode()) {
        const text = walker.currentNode, el = text.parentElement;
        if (!text.data.trim() || el.closest('select,textarea,script,style') ||
            picker || !el.checkVisibility()) continue;
        range.selectNodeContents(text);
        for (const r of range.getClientRects()) add(el,r,getComputedStyle(el).color);
      }
      for (const el of document.querySelectorAll(picker ? '#theme option' : 'input,textarea,select')) {
        if (!picker && (!el.checkVisibility() || ['checkbox','radio','file'].includes(el.type))) continue;
        if (!picker && !el.value && !el.placeholder && !el.matches('select')) continue;
        const hint = !el.value && el.placeholder ? '::placeholder' : null;
        add(el,el.getBoundingClientRect(),getComputedStyle(el,hint).color,7);
      }
      // Hide only glyphs, preserving currentColor, geometry, shadows and backdrop.
      const sheet = document.styleSheets[0];
      sheet.insertRule('* , input::placeholder, textarea::placeholder { -webkit-text-fill-color: transparent !important }',0);
      return boxes;
    }""", picker)
    try:
        assert page.locator("body").evaluate(
            "el => getComputedStyle(el).webkitTextFillColor === 'rgba(0, 0, 0, 0)'")
        pixels = page.screenshot(full_page=not picker)
    finally:
        page.evaluate("document.styleSheets[0].deleteRule(0)")
    assert boxes, name
    return page.evaluate("""async ([encoded, boxes]) => {
      const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
      const img = await createImageBitmap(new Blob([bytes],{type:'image/png'}));
      const ctx = new OffscreenCanvas(img.width,img.height).getContext('2d');
      ctx.drawImage(img,0,0);
      const data = ctx.getImageData(0,0,img.width,img.height).data;
      const linear = Array.from({length:256}, (_,v) => v <= 10 ? v/3294.6 : ((v/255+.055)/1.055)**2.4);
      const lum = (r,g,b) => .2126*linear[r]+.7152*linear[g]+.0722*linear[b]+.05;
      const failures = [];
      let minimum=22;
      for (const [tag,color,x,y,w,h] of boxes) {
        const fg=lum(...color.match(/[0-9]+/g).map(Number));
        let low=22;
        for(let j=Math.max(0,Math.ceil(y)); j<Math.min(img.height,Math.floor(y+h)); j++)
          for(let i=Math.max(0,Math.ceil(x)); i<Math.min(img.width,Math.floor(x+w)); i++) {
            const k=4*(i+j*img.width), bg=lum(data[k],data[k+1],data[k+2]);
            low=Math.min(low,Math.max(fg/bg,bg/fg));
          }
        if(low<4.5 || low===22) failures.push([tag,color,Math.round(x),Math.round(y),low]);
        minimum=Math.min(minimum,low);
      }
      return [minimum, failures];
    }""", [base64.b64encode(pixels).decode(), boxes])


def preview_icons(browser, app, out):
    """Exercise the actual launcher wrapper on a second loopback address."""
    import launcher_preview
    preview = make_server("127.0.0.2", 8091, launcher_preview.preview_handler(app))
    thread = threading.Thread(target=preview.serve_forever, daemon=True)
    thread.start()
    try:
        page = browser.new_page()
        errors = []
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.goto("http://127.0.0.2:8091/")
        expect(page.get_by_role("status")).to_contain_text("BRANCH PREVIEW")
        expect(page.locator(".brand")).to_contain_text("SecAudit")
        for theme in ("Light", "Dark"):
            page.select_option("#theme", theme)
            assert not contrast(page, theme)[1]
            page.screenshot(path=out / ("Preview-" + theme + ".png"))
        assert not errors, errors
        page.close()
    finally:
        preview.shutdown()
        thread.join()
        preview.server_close()


def check(page, out, axe=None):
    errors = []

    def snapshot(name):
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), name
        assert page.locator(".issue .badge").evaluate_all("""badges => badges.every(
          b => b.clientHeight <= parseFloat(getComputedStyle(b).lineHeight) + 8)"""), name
        unnamed = page.locator("button,a[href]").evaluate_all("""els => els.filter(el =>
          el.offsetWidth && !/[a-z0-9]/i.test(el.textContent) && !el.ariaLabel).length""")
        assert not unnamed, name
        if name != 'report':
            low, issues = contrast(page, name)
            print(name, round(low, 2), flush=True)
            if issues:
                errors.append((name, issues[:3]))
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

    for ext in ("ico","svg"):
        assert page.evaluate("""async ext => {
            const image = new Image();
            image.src = document.querySelector('link[rel=icon][href$="'+ext+'"]').href;
            await image.decode();
            return image.naturalWidth > 0;
        }""", ext)

    page.goto("http://127.0.0.1:8090/?project=1")
    page.emulate_media(reduced_motion="reduce")
    page.locator("nav a").filter(has_text="Settings").click()
    folder = page.locator("#report-folder")
    expect(folder).to_contain_text("Not configured")
    folder.locator("[name=path]").fill("D:/AssessmentReports")
    folder.locator("[name=name]").fill("Local assessment reports")
    folder.locator("button").click()
    expect(folder).to_contain_text("Path saved")
    page.select_option("#theme", "Light")
    snapshot("Folder-settings")
    page.goto("http://127.0.0.1:8090/?project=1")
    page.select_option("#theme", "Dark")
    page.click("#record-access")
    page.fill("#authorize [name=domain]", "a.example.test")
    page.fill("#authorize [name=day]", page.evaluate(
        "new Date(Date.now()-new Date().getTimezoneOffset()*60000).toISOString().slice(0,10)"))
    page.check("#authorize [name=confirmed]")
    page.screenshot(path=out / "Authorization.png")
    page.click("#authorize button[type=submit], #authorize button:not([type])")
    expect(page.locator(".report-setup")).to_contain_text("Authorized")
    snapshot("Project-status")
    select = page.locator("#theme")
    expect(page.get_by_role("combobox", name="Theme")).to_be_visible()
    assert page.locator("button").first.evaluate("e => getComputedStyle(e).transitionDuration === '0s'")
    for theme in ("Light", "Dark"):
        select.select_option(theme)
        select.focus()
        page.keyboard.press("Alt+ArrowDown")
        page.wait_for_selector("#theme:open")
        expect(select.get_by_role("option")).to_have_count(3)
        page.screenshot(path=out / ("Menu-" + theme + ".png"))
        low, issues = contrast(page, "picker", True)
        print("Menu-" + theme, round(low, 2))
        if issues:
            errors.append((theme, issues))
        page.keyboard.press("Escape")
        expect(select).to_have_value(theme)
    select.focus()
    page.keyboard.press("Alt+ArrowDown")
    page.keyboard.press("ArrowUp")
    page.keyboard.press("Enter")
    expect(select).to_have_value("Light")
    page.keyboard.press("Alt+ArrowDown")
    page.keyboard.press("d")
    page.keyboard.press("Enter")
    expect(select).to_have_value("Dark")
    cdp = page.context.new_cdp_session(page)
    panel = page.locator(".panel").first
    assert panel.evaluate("e => getComputedStyle(e).backdropFilter !== 'none'")
    cdp.send("Emulation.setEmulatedMedia", {"features": [
        {"name": "prefers-reduced-transparency", "value": "reduce"}]})
    assert page.evaluate("matchMedia('(prefers-reduced-transparency: reduce)').matches")
    assert panel.evaluate("""e => getComputedStyle(e).backdropFilter === 'none' &&
        getComputedStyle(e).backgroundColor.startsWith('rgb(')""")
    snapshot("Solid")
    cdp.detach()
    assert panel.evaluate("e => getComputedStyle(e).backdropFilter !== 'none'")
    home_link = page.locator("nav a").first
    page.keyboard.press("Tab")
    page.keyboard.press("Home")
    home_link.focus()
    assert home_link.evaluate("a => a.matches(':focus-visible') && getComputedStyle(a).outlineWidth === '3px'")
    home_link.blur()
    page.evaluate("window.scrollTo(0,0)")
    for label in ("Home", "Results", "Coverage", "History", "Settings", "Upload", "Reports"):
        page.locator("nav a").filter(has_text=label).click()
        if label == "Upload" and page.locator(".chooser").count():
            page.locator(".chooser a").first.click()
        for theme in ("Light", "Dark"):
            page.select_option("#theme", theme)
            snapshot(label + "-" + theme)
            if label in ("Home", "Results", "Coverage"):
                page.set_viewport_size({"width": 390, "height": 844})
                snapshot(label + "-mobile-" + theme)
                page.set_viewport_size({"width": 1360, "height": 900})
    page.locator("select[name=project]").select_option("1")
    page.get_by_role("button", name="Print / Save as PDF").click()
    expect(page.locator(".cover")).to_contain_text("Observation only")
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
            browser = pw.chromium.launch(executable_path=sys.argv[3] if len(sys.argv) > 3 else None)
            page = browser.new_page(viewport={"width": 1360, "height": 900})
            page.set_default_timeout(6000)
            exercise(page, password, out, dest)
            check(page, out, axe)
            preview_app = create_app(Path(tmp) / "preview.db", secrets.token_bytes(32),
                                     generate_password_hash(password), dest, secrets.token_bytes(32))
            preview_icons(browser, preview_app, out)
            print(browser.version, "PASS Glass, accessible controls, favicon, motion, focus, mobile and report")
            browser.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
