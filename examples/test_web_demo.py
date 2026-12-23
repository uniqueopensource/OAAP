"""Optional local UI test using Playwright and a Chromium installation."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]

def run():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0)); port=sock.getsockname()[1]
    with tempfile.TemporaryFile(mode="w+") as log:
        proc=subprocess.Popen([sys.executable,str(ROOT/"examples/web_demo.py"),"--port",str(port)],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            url=f"http://127.0.0.1:{port}"
            for _ in range(120):
                if proc.poll() is not None:
                    log.seek(0); raise RuntimeError(log.read())
                try:
                    with urlopen(url+"/api/state",timeout=1) as res:
                        if res.status==200: break
                except Exception: pass
                time.sleep(.25)
            else: raise RuntimeError("demo unavailable")
            with sync_playwright() as pw:
                executable=os.getenv("CHROMIUM_PATH")
                browser=pw.chromium.launch(**({"executable_path":executable} if executable else {}),headless=True,args=["--no-sandbox"])
                page=browser.new_page(viewport={"width":1366,"height":1024})
                page.goto(url)
                expect(page.get_by_role("heading",name="Give agents authority. Keep control.")).to_be_visible()
                expect(page.get_by_role("button",name="Approve synthetic delete")).to_be_disabled()
                page.get_by_role("button",name="Read synthetic record").click()
                expect(page.locator("#status")).to_have_text("ALLOW")
                page.get_by_role("button",name="Simulate delete request").click()
                expect(page.locator("#status")).to_have_text("HOLD")
                expect(page.get_by_text("The gateway is holding the action. Nothing has been deleted.")).to_be_visible()
                expect(page.get_by_role("button",name="Approve synthetic delete")).to_be_enabled()
                page.screenshot(path=str(ROOT/"examples/web/oaap-console.png"),full_page=True)
                page.get_by_role("button",name="Approve synthetic delete").click()
                expect(page.locator("#status")).to_have_text("APPROVE")
                expect(page.get_by_role("button",name="Approve synthetic delete")).to_be_disabled()
                expect(page.locator("#receipts tr").last).to_contain_text("SUCCEEDED")
                expect(page.locator("#chain-status")).to_contain_text("VERIFIED")
                page.set_viewport_size({"width":390,"height":844})
                assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
                browser.close()
                print("PASS: desktop/mobile UI, held approval state, signed evidence, approved local outcome")
        finally:
            try: os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid,signal.SIGKILL);proc.wait()

if __name__=="__main__":run()
