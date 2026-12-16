"""Browser end-to-end test: create vault, add items, health, change master password, re-unlock.

pip install playwright && playwright install chromium
make dev            # in another terminal
python scripts/e2e_browser.py http://localhost:8000
"""

import asyncio
import os
import sys
import time
from pathlib import Path

from playwright.async_api import async_playwright

URL = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000").rstrip("/") + "/"
SHOTS = os.environ.get("SHOTS_DIR")


async def main():
    async with async_playwright() as p:
        b = (
            await p.chromium.launch(executable_path=os.environ.get("CHROME"), args=["--no-sandbox"])
            if os.environ.get("CHROME")
            else await p.chromium.launch()
        )
        ctx = await b.new_context(viewport={"width": 1440, "height": 900})
        await ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=URL[:-1])
        pg = await ctx.new_page()
        logs = []
        pg.on("console", lambda m: logs.append(f"{m.type}: {m.text}") if m.type in ("error", "warning") else None)
        pg.on("pageerror", lambda e: logs.append("PAGEERR " + str(e)))
        await pg.goto(URL)
        await pg.wait_for_timeout(800)
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_auth.png")
        # register
        await pg.fill("#email", "priyanshi@example.com")
        await pg.fill("#master", "weak123")
        await pg.fill("#master2", "weak123")
        await pg.click("#auth-submit")
        await pg.wait_for_timeout(400)
        print("weak master ->", await pg.text_content("#auth-status"))
        mp = "Monsoon-Chai-Lantern-1987-orbit"
        await pg.fill("#master", mp)
        await pg.fill("#master2", mp)
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_register.png")
        await pg.click("#auth-submit")
        await pg.wait_for_selector("#vault-view:not([hidden])", timeout=30000)
        print("toast:", await pg.text_content("#toast"))
        items = [
            ("GitHub", "https://github.com", "priyanshi-dev", None),
            ("HDFC NetBanking", "https://netbanking.hdfcbank.com", "priyanshi.s", "India@123"),
            ("Instagram", "https://instagram.com", "priyanshi.s", "India@123"),
            ("Gmail", "https://mail.google.com", "priyanshi@example.com", None),
            ("LeetCode", "https://leetcode.com", "priyanshi_codes", None),
            ("Amazon", "https://amazon.in", "priyanshi@example.com", "password1"),
        ]
        for name, url, user, pw in items:
            await pg.click("#new-item")
            await pg.fill("#f-name", name)
            await pg.fill("#f-url", url)
            await pg.fill("#f-username", user)
            if pw:
                await pg.fill("#f-password", pw)
            else:
                await pg.click("#f-gen")
            await pg.click("#save-item")
            await pg.wait_for_timeout(250)
        await pg.click(".item >> text=HDFC NetBanking")
        await pg.wait_for_timeout(300)
        await pg.click("[data-toggle=f-password]")
        await pg.wait_for_timeout(200)
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_vault.png")
        await pg.click("#nav button[data-view=health]")
        await pg.wait_for_timeout(400)
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_health.png")
        await pg.click("#nav button[data-view=generator]")
        await pg.wait_for_timeout(300)
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_gen.png")
        await pg.click("#nav button[data-view=activity]")
        await pg.wait_for_timeout(500)
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_activity.png")
        # change password (wrong current first)
        await pg.click("#nav button[data-view=settings]")
        await pg.wait_for_timeout(400)
        np = "Neem-Tree-Kite-Harbour-2031-zest!"
        await pg.fill("#pc-current", "not my password")
        await pg.fill("#pc-new", np)
        await pg.fill("#pc-new2", np)
        await pg.click("#pw-change button[type=submit]")
        await pg.wait_for_timeout(2500)
        print("wrong current ->", await pg.text_content("#pc-status"))
        await pg.fill("#pc-current", mp)
        await pg.click("#pw-change button[type=submit]")
        for _ in range(60):
            t = await pg.text_content("#pc-status")
            if "changed" in t or "incorrect" not in t and "Re-deriving" not in t and t:
                break
            await pg.wait_for_timeout(250)
        print("change ->", await pg.text_content("#pc-status"))
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_settings.png")
        # lock + unlock with new password
        await pg.click("#lock-btn")
        await pg.wait_for_timeout(300)
        await pg.fill("#master", mp)
        await pg.click("#auth-submit")
        await pg.wait_for_timeout(2500)
        print("old pw unlock ->", await pg.text_content("#auth-status"))
        await pg.fill("#master", np)
        await pg.click("#auth-submit")
        await pg.wait_for_selector("#vault-view:not([hidden])", timeout=30000)
        n = await pg.locator(".item").count()
        print("items after re-key + unlock:", n)
        # ---- two-factor: enable from the UI, then unlock with a live TOTP code and with a recovery code
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from app import totp

        await pg.click("#nav button[data-view=settings]")
        await pg.wait_for_timeout(400)
        await pg.click("#twofa-enable")
        await pg.wait_for_timeout(400)
        secret = (await pg.text_content("#twofa-secret")).replace(" ", "")
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_2fa_setup.png")
        await pg.fill("#twofa-code", totp.totp(secret))
        await pg.click("#twofa-confirm-form button[type=submit]")
        await pg.wait_for_timeout(600)
        codes = [c.strip() for c in await pg.locator("#twofa-codes-list li").all_text_contents()]
        print("2fa enabled, recovery codes:", len(codes), "|", await pg.text_content("#twofa-msg"))
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_2fa_codes.png", full_page=True)
        await pg.click("#lock-btn")
        await pg.wait_for_timeout(300)
        await asyncio.sleep(30 - time.time() % 30 + 1)  # enrolment code is single-use: wait for the next one
        await pg.fill("#master", np)
        await pg.click("#auth-submit")
        await pg.wait_for_selector("#otp-step:not([hidden])", timeout=30000)
        print("after password ->", await pg.text_content("#auth-status"))
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_otp_step.png")
        await pg.fill("#otp", totp.totp(secret))
        await pg.click("#auth-submit")
        await pg.wait_for_selector("#vault-view:not([hidden])", timeout=30000)
        print("unlocked with TOTP, items:", await pg.locator(".item").count())
        await pg.click("#lock-btn")
        await pg.fill("#master", np)
        await pg.click("#auth-submit")
        await pg.wait_for_selector("#otp-step:not([hidden])", timeout=30000)
        await pg.click("#toggle-recovery")
        await pg.fill("#recovery", codes[0])
        await pg.click("#auth-submit")
        await pg.wait_for_selector("#vault-view:not([hidden])", timeout=30000)
        print("unlocked with recovery code")

        # ---- CSV import + encrypted backup / restore
        await pg.click("#nav button[data-view=settings]")
        await pg.wait_for_timeout(300)
        csv = Path(os.environ.get("TMPDIR", "/tmp")) / "chrome_export.csv"
        csv.write_text(
            "name,url,username,password,note\nNetflix,https://netflix.com,me@x.com,n3tfl1x!,\n"
            '"Bank, Ltd",https://bank.example,acct-9,"p""q",multi\n'
        )
        pg.once("dialog", lambda d: asyncio.ensure_future(d.accept()))
        await pg.set_input_files("#csv-file", str(csv))
        await pg.wait_for_timeout(1500)
        print("csv ->", await pg.text_content("#transfer-msg"))
        async with pg.expect_download() as dl:
            await pg.click("#export-backup")
        backup_path = Path(os.environ.get("TMPDIR", "/tmp")) / "backup.json"
        await (await dl.value).save_as(str(backup_path))
        backup_json = backup_path.read_text()
        assert "n3tfl1x" not in backup_json and "Netflix" not in backup_json, "backup must be encrypted"
        await pg.set_input_files("#restore-file", str(backup_path))
        await pg.wait_for_timeout(300)
        await pg.fill("#restore-pw", np)
        await pg.click("#restore-form button[type=submit]")
        for _ in range(40):
            msg = await pg.text_content("#transfer-msg")
            if msg.startswith("Restored") or "rong" in msg:
                break
            await pg.wait_for_timeout(250)
        print("restore ->", msg)
        SHOTS and await pg.screenshot(path=f"{SHOTS}/sv_settings_full.png", full_page=True)
        await pg.click("#nav button[data-view=items]")
        await pg.wait_for_timeout(300)
        total = await pg.locator(".item").count()
        print("items after import + restore:", total)
        assert total == 16, total  # 6 + 2 imported, then all 8 restored as copies
        print("console:", logs)
        assert n == 6, "all items should decrypt after re-keying"
        await b.close()


asyncio.run(main())
