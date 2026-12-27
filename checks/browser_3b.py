"""Real Chromium, isolated local app and instrumented synthetic Dojo adapter."""
import json
import secrets
import sys
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright
from werkzeug.security import generate_password_hash
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app
from dojo import DojoError
from fixtures_b import examples, NMAP_FULL
from test_local_fields import cases


class Destination:
    def __init__(self):
        self.offline = False
        self.calls = []
        self.sent = []

    def request(self, method, path):
        self.calls.append(path)
        assert method == "GET" and path == "engagements/9/"
        if self.offline:
            raise DojoError
        return {"id":9}

    def send(self, engagement, payload, **kwargs):
        assert engagement == 9
        self.sent.append(payload)
        return 10

    def read(self, test, engagement):
        assert (test, engagement) == (10,9)
        return {"total":1, "findings":[{"id":1}]}


def exercise(page, dest, password, out):
    def snap(name):
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        page.screenshot(path=str(out / (name+'.png')),full_page=True)

    def choose(raw, counts, filename='catalog.json', drop=False):
        with page.expect_response(lambda r: r.url.endswith('/uploads') and r.request.method=='POST'):
            if drop:
                page.locator('#drop').evaluate("""(el,text)=>{
                    const transfer=new DataTransfer();
                    transfer.items.add(new File([text],'catalog.json'));
                    el.dispatchEvent(new DragEvent('drop',{bubbles:true,dataTransfer:transfer}));
                }""",raw.decode())
            else:
                page.set_input_files('#file',{'name':filename,'mimeType':'application/octet-stream','buffer':raw})
        expect(page.locator('#choose')).to_be_enabled()
        if counts:
            for k,n in zip(['accepted','excluded','rejected'],counts):
                expect(page.locator('#'+k)).to_have_text(str(n))

    base='http://127.0.0.1:8090'
    page.goto(base)
    page.fill('#password',password)
    page.press('#password','Enter')
    expect(page.locator('#new')).to_be_visible()
    headers={'Origin':base,'X-SecAudit':'1'}
    assert page.request.post(base+'/projects',headers=headers,data={
        'name':'Juniper Library','engagement':9,'allow':['*.example.test','192.0.2.0/24'],
        'exclude':['private.example.test']}).status==201
    page.reload()
    page.get_by_text('Upload a report',exact=True).click()
    expect(page.locator('#choose')).to_be_visible()
    snap('01-upload')
    choose(b'{"broken":', (0,0,1))
    expect(page.locator('#confirm')).to_be_hidden()
    snap('02-rejected')
    choose(b'private.example.test',(0,1,0),'inventory.txt')
    expect(page.locator('#confirm')).to_be_hidden()
    expect(page.locator('#records')).to_contain_text('Explicit exclusion')
    snap('03-excluded')
    choose(b'{"site":[],"@version":"1"}',None)
    expect(page.locator('#problem')).to_contain_text('Traditional XML')
    sample=dict(examples("sample"))
    data=json.loads(sample['nuclei-json'])
    data[0]['matched-at']=data[0]['host']='https://library.example.test/'
    data[0]['info']['name']='Catalog notice'
    data[1]['matched-at']=data[1]['host']='https://private.example.test/'
    invalid = dict(data[0])
    invalid["matched-at"]="https://invalid_host/"
    choose(json.dumps([invalid,dict(data[0],type='dns')]).encode(),(0,0,2))
    expect(page.locator('#records')).to_contain_text('Unsupported hostname format')
    expect(page.locator('#records')).to_contain_text('Unsupported report type')
    data.append({})
    raw=json.dumps(data).encode()
    choose(raw,(1,1,1),drop=True)
    expect(page.locator('#format')).to_contain_text('Nuclei JSON')
    expect(page.locator('#records')).to_contain_text('Missing or invalid required field: type')
    snap('04-preview')
    assert not dest.calls and not dest.sent
    with patch('app.time') as clock:
        clock.monotonic.return_value=10**12
        page.click('#confirm')
        expect(page.locator('#problem')).to_contain_text('expired')
    snap('05-expired')
    assert not dest.calls
    dest.offline=True
    choose(raw,(1,1,1))
    page.click('#confirm')
    expect(page.locator('#problem')).to_contain_text('offline')
    snap('06-offline')
    assert not dest.sent and len(dest.calls)==1
    assert page.request.get(base+'/uploads').json()['uploads']==[]
    dest.offline=False
    choose(raw,(1,1,1))
    page.click('#confirm')
    expect(page.locator('#headingUpload')).to_have_text('Import complete')
    assert len(dest.sent)==1 and len(json.loads(dest.sent[0]))==1
    assert b'private.example.test' not in dest.sent[0]
    snap('07-confirmed')
    page.get_by_text('Upload another',exact=True).click()
    for kind,raw,_ in cases():
        choose(raw,(2 if kind=='gitleaks' else 1,0,0),'report.data')
        if kind=='gitleaks':
            assert 'FAKE_PRIVATE' not in page.locator('#records').inner_text()
        page.click('#cancel')
        expect(page.locator('#guide')).to_be_visible()
    choose(NMAP_FULL,(1,0,0),'report.json')
    expect(page.locator('#format')).to_contain_text('Nmap XML')
    snap('09-nmap')
    page.click('#confirm')
    expect(page.locator('#headingUpload')).to_have_text('Import complete')
    assert len(dest.sent)==2 and b'<nmaprun' in dest.sent[1]
    assert all(x not in dest.sent[1] for x in (b'PRIVATE_', b'xml-stylesheet', b'DOCTYPE'))
    expect(page.locator('#saved')).to_have_text('1')
    expect(page.locator('#returned')).to_have_text('1')
    page.get_by_text('Upload another',exact=True).click()
    dest.offline=True
    page.set_viewport_size({'width':390,'height':844})
    page.select_option('#theme','Dark')
    choose(sample['subfinder-jsonl'],(2,0,0),'hosts.jsonl')
    snap('08-mobile')
    page.click('#confirm')
    expect(page.locator('#status')).to_contain_text('saved locally')
    assert len(dest.sent)==2 and len(dest.calls)==3
    assert len(page.request.get(base+'/uploads').json()['uploads'])==3


if __name__=='__main__':
    out=Path(sys.argv[1])
    out.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as folder, sync_playwright() as pw:
        password=secrets.token_hex(16)
        dest=Destination()
        app=create_app(Path(folder)/'fixture.db',secrets.token_bytes(32),
                       generate_password_hash(password),dest,secrets.token_bytes(32))
        server=make_server('127.0.0.1',8090,app,threaded=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            browser=pw.chromium.launch(executable_path=sys.argv[2] if len(sys.argv)>2 else None)
            page=browser.new_page(viewport={'width':1360,'height':880},color_scheme='light')
            page.set_default_timeout(7000)
            errors=[]
            page.on('pageerror',lambda e: errors.append(str(e)))
            exercise(page,dest,password,out)
            assert not errors,errors
            print(browser.version,'PASS, remote fixture writes',len(dest.sent))
            browser.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
