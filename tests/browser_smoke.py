"""Optional real-browser smoke test; requires Playwright + Chromium."""
import os
import tempfile
import threading
from playwright.sync_api import sync_playwright, expect
from jun_soc.core import Store
from jun_soc.__main__ import create_server

def main():
    with tempfile.TemporaryDirectory() as directory:
        store=Store(directory)
        store.replay()
        server,token=create_server(store,0)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            with sync_playwright() as p:
                options={"headless":True}
                if os.environ.get("CHROMIUM_EXECUTABLE"):
                    options["executable_path"]=os.environ["CHROMIUM_EXECUTABLE"]
                browser=p.chromium.launch(**options)
                page=browser.new_page(viewport={"width":1440,"height":1000})
                errors=[]
                page.on("pageerror",lambda error:errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{server.server_port}/")
                page.locator("#token").fill(token)
                page.locator("#login-form button").click()
                expect(page.locator("#app")).to_be_visible()
                expect(page.locator("#observations")).to_have_text("177")
                expect(page.locator("#alerts")).to_have_text("27")
                page.locator("#replay").click()
                expect(page.locator("#status")).to_have_text("追加 0 件 / 重複 240 件")
                page.locator("#tick").click()
                expect(page.locator("#observations")).to_have_text("178")
                page.locator("#queue-preview button").first.click()
                expect(page.locator("#case-note")).to_be_visible()
                page.locator("#case-state").select_option("triage")
                page.locator("#case-note").fill("<img src=x onerror=alert(1)>")
                page.get_by_role("button",name="レビューを保存").click()
                expect(page.locator("#status")).to_have_text("レビューを保存しました")
                expect(page.locator("#detail")).to_contain_text("<img src=x onerror=alert(1)>")
                assert page.locator("#detail img").count()==0
                page.locator('[data-page="events"]').click()
                expect(page.locator("#event-rows tr")).to_have_count(80)
                page.locator("#kind-filter").select_option("alert")
                expect(page.locator("#event-rows tr")).to_have_count(27)
                with page.expect_download() as dl:
                    page.locator("#export-json").click()
                assert dl.value.suggested_filename=="jun-soc-demo.json"
                page.locator('[data-page="overview"]').click()
                expect(page.locator("#ratio")).to_have_text("3.7%")
                if os.environ.get("SOC_SCREENSHOT"):
                    page.screenshot(path=os.environ["SOC_SCREENSHOT"],full_page=True)
                page.set_viewport_size({"width":390,"height":844})
                assert page.locator("body").evaluate("(e) => e.scrollWidth")<=390
                page.set_viewport_size({"width":1440,"height":1000})
                page.locator("#lock").click()
                expect(page.locator("#login")).to_be_visible()
                assert not errors,errors
                browser.close()
                print("Browser smoke: PASS (auth, replay, tick, queue, note XSS rendering, filters, export, responsive, lock)")
        finally:
            server.shutdown();server.server_close();thread.join()
if __name__=="__main__":main()
