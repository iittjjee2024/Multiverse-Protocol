"""Drive the dashboard in headless Chrome: check for JS errors and capture screenshots for the deck.
Requires the server running (python run.py) and `pip install playwright` (uses the installed Chrome)."""
import sys
import time
from pathlib import Path

import requests_shim  # noqa: F401  (tiny urllib wrapper, see below)
from playwright.sync_api import sync_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
OUT = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)
post = requests_shim.post

errors = []
with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=True)
    page = browser.new_page(viewport={"width": 1680, "height": 1050}, device_scale_factor=1.25)
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    post(f"{BASE}/api/reset")
    post(f"{BASE}/api/speed", {"speed": 2})
    page.goto(BASE)
    page.wait_for_timeout(7000)
    page.screenshot(path=str(OUT / "01_baseline.png"))

    post(f"{BASE}/api/scenario/doomsday")
    t0 = time.time()
    while time.time() - t0 < 60:
        st = requests_shim.get(f"{BASE}/api/state")
        sc = st["scenarios"][-1] if st["scenarios"] else {}
        if sc.get("stage") == "Lateral Movement":
            break
        page.wait_for_timeout(1000)
    page.wait_for_timeout(3500)
    page.screenshot(path=str(OUT / "02_attack_live.png"))
    post(f"{BASE}/api/pause", {"enabled": True})

    page.click("button.tab[data-tab=incidents]")
    page.wait_for_timeout(800)
    page.locator(".tabs-panel").screenshot(path=str(OUT / "03_incidents.png"))

    page.locator("#incidents button.primary").first.click()
    page.wait_for_selector(".uni", timeout=15000)
    page.wait_for_timeout(1800)
    page.locator(".tabs-panel").screenshot(path=str(OUT / "04_multiverse.png"))

    page.click("button.tab[data-tab=model]")
    page.wait_for_timeout(1500)
    page.locator(".tabs-panel").screenshot(path=str(OUT / "05_model.png"))

    page.evaluate("openDevice('ws-06')")
    page.wait_for_timeout(1000)
    page.screenshot(path=str(OUT / "06_device_drawer.png"))
    page.keyboard.press("Escape")

    # collapse into recommended universe, resume, observe containment
    page.click("button.tab[data-tab=multiverse]")
    page.locator(".mv-rec button.ok").click()
    post(f"{BASE}/api/pause", {"enabled": False})
    page.wait_for_timeout(9000)
    page.screenshot(path=str(OUT / "07_contained.png"))
    page.screenshot(path=str(OUT / "08_full_page.png"), full_page=True)
    post(f"{BASE}/api/speed", {"speed": 1})
    browser.close()

print("JS errors:", errors or "none")
print("Screenshots ->", OUT)
