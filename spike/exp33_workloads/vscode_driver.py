"""Drives a VS Code server in a Sandbox with a browser, as a person would: opens a repository,
opens files, types, saves, goes to definitions, uses a terminal, and reloads the window.

    vscode_driver.py <url> <token> <screenshots dir> <seconds> <seconds of looking only> <repository> <file> <symbol> [<repository> <file> <symbol>...]

Prints one JSON object per action. The server, its extension host and the language servers run in
the Sandbox, as they do for a desktop VS Code over Remote-SSH; the editor's own window runs here."""

import json
import sys
import time

from playwright.sync_api import sync_playwright


def say(**what):
    print(json.dumps({"t": round(time.time(), 1), **what}), flush=True)


def open_file(page, path, line=None):
    page.keyboard.press("Control+p")
    page.wait_for_selector(".quick-input-widget input", timeout=15000)
    page.keyboard.type(path + (f":{line}" if line else ""), delay=20)
    page.wait_for_timeout(2500)
    page.keyboard.press("Enter")
    page.wait_for_selector(".monaco-editor .view-lines", timeout=30000)
    page.wait_for_timeout(1500)


def active_tab(page):
    tab = page.query_selector(".tabs-container .tab.active")
    return tab.get_attribute("aria-label") if tab else None


def trust(page):
    """A folder that nobody trusted opens in Restricted Mode, where no extension runs."""
    page.wait_for_timeout(4000)
    badge = page.locator(".statusbar-item", has_text="Restricted Mode")
    if badge.count() == 0:
        return "trusted"
    badge.first.click()
    page.wait_for_selector(".workspace-trust-editor .monaco-button", timeout=30000)
    page.locator(".workspace-trust-editor .monaco-button", has_text="Trust").first.click()
    page.wait_for_timeout(8000)
    return "restricted" if page.locator(".statusbar-item", has_text="Restricted Mode").count() else "trusted now"


def definition(page, symbol):
    """Puts the cursor on `symbol` and goes to its definition; where the editor ended up."""
    page.keyboard.press("Control+Home")
    page.keyboard.press("Control+f")
    page.keyboard.type(symbol, delay=30)
    page.wait_for_timeout(800)
    page.keyboard.press("Escape")
    page.keyboard.press("ArrowLeft")
    page.keyboard.press("ArrowRight")
    before = (active_tab(page), position(page))
    started = time.time()
    page.keyboard.press("F12")
    while time.time() - started < 60:
        page.wait_for_timeout(250)
        now = (active_tab(page), position(page))
        if now != before and now[0]:
            return {"moved": True, "seconds": round(time.time() - started, 2), "to": now}
    return {"moved": False, "at": before}


def position(page):
    item = page.query_selector("[id='status.editor.selection']")
    return item.inner_text() if item else None


def main():
    url, token, shots, seconds, looking = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), float(sys.argv[5])
    places = [sys.argv[i:i + 3] for i in range(6, len(sys.argv), 3)]
    deadline = time.time() + seconds
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        context = browser.new_context(viewport={"width": 1400, "height": 900})
        page = context.new_page()
        page.on("dialog", lambda dialog: dialog.accept())
        rounds = 0
        while time.time() < deadline:
            for repository, file, symbol in places:
                if time.time() >= deadline:
                    break
                started = time.time()
                try:
                    page.goto(f"{url}/?tkn={token}&folder={repository}", timeout=120000)
                    page.wait_for_selector(".monaco-workbench .explorer-folders-view, .monaco-workbench .part.editor", timeout=120000)
                    say(action="open_folder", folder=repository, seconds=round(time.time() - started, 1))
                    page.wait_for_timeout(4000)
                    state = trust(page)
                    say(action="trust", state=state)
                    if state == "trusted now":
                        # The page about trust lies over the window.
                        page.goto(f"{url}/?tkn={token}&folder={repository}", timeout=120000)
                        page.wait_for_timeout(8000)
                    open_file(page, file)
                    say(action="open_file", tab=active_tab(page))
                    page.wait_for_timeout(45000)
                    stay = time.time() + 540
                    while time.time() < min(stay, deadline):
                        say(action="definition", **definition(page, symbol))
                        open_file(page, file)
                        page.keyboard.press("Control+End")
                        page.keyboard.press("Enter")
                        mark = "#" if file.endswith(".py") else "//"
                        page.keyboard.type(f"{mark} exp33 {rounds} {int(time.time())}", delay=60)
                        page.keyboard.press("Escape")
                        page.keyboard.press("Control+s")
                        page.wait_for_timeout(15000)
                        say(action="edit", tab=active_tab(page))
                    page.screenshot(path=f"{shots}/{rounds}-{repository.rsplit('/', 1)[-1]}.png", timeout=10000)
                except Exception as e:
                    say(action="failed", folder=repository, error=str(e)[:300])
                    # A window that hangs is given up for a new one, as a person would.
                    try:
                        page.screenshot(path=f"{shots}/failed-{int(time.time())}.png", timeout=10000)
                    except Exception:
                        say(action="hung")
                    page.close()
                    page = context.new_page()
                    page.on("dialog", lambda dialog: dialog.accept())
            rounds += 1
            say(action="reload", round=rounds)
        # Left open, nobody typing.
        say(action="looking")
        page.wait_for_timeout(looking * 1000)
        say(action="closed")
        browser.close()


main()
