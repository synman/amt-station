"""The built-client verifier (test_console_verifier.py) on a DEPLOYED console: every page, 360, 600, 1024 and 1440 px, both themes, and FAILS n.

What differs from the suite's run, and why:

  - The suite holds a scripted mirror and terminal, each with a call in flight. A live host has whatever it has, mostly neither, and then the Console
    and Serial pages frame nothing. So a page is ready at its frame OR at a panel that says why there is none (``SETTLED``). A panel that is still
    reading, or that reports a fault, is not ready: that render times out and counts.
  - The phone height ceiling is not applied (designer ruling 2026-10-22, docs/ux-design-2026-10-20.md 11.3): it is a ratchet on the fixtures, and a live
    page's height is the host's data.
  - No confirmation sheet is opened, since the force probe holds a hard-reset control. The browser also stops every request that is not a read before it
    leaves (``write_guard``), and a stopped one is a failure.

Signing in enrolls one probe passkey with a one-time code, through deploy/amt_admin.py, and the run removes it by its exact name when it ends. That
writes two files of the console's data folder, so ask first where that needs asking. Nothing secret is printed or written to the output file.

    AMT_SECRETS_CLI=... AMT_ADMIN_DEPLOY_DIR=... AMT_ADMIN_SSH_ENTRY=... \\
        python3 console/tests/live_verify.py --origin https://amt-console.example.com --device my-server-1 --out live_verify.json
"""
import argparse
import json
import shlex
import sys
import time
import types
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
sys.path += [str(HERE.parent.parent / "tests"), str(HERE.parent.parent / "deploy"), str(HERE.parent.parent)]

import mcp_client  # noqa: E402
import test_console_verifier as V  # noqa: E402 - imported before the browser starts: its modules call asyncio.run at import

SETTLED = ("stopped", "other", "consent", "unreachable")        # the states of embed.js that say why there is no frame; the rest are not settled
SCREENS = {"console": "#kvm-screen", "serial": "#sol-screen"}
READ_ACTIONS = ("status", "list", "verify")
WAIT_MS = 70000                                                 # past the console's own 60 s limit on a call: a slow answer is not a page that hung
STATS = ("renders", *V.PROBE_KEYS)


def live_spec(spec, device):
    """The page's entry for a live host: its own key in the path, a settled screen as ready, and no confirmation sheet."""
    name, path, ready, _sheets = spec
    if name in SCREENS:
        ready = ", ".join([ready, *(f'{SCREENS[name]} [data-screen-state="{s}"]' for s in SETTLED)])
    return name, path.replace(f"/server/{V.KEY}", f"/server/{device}"), ready, False


def is_read(method, path, body):
    """Whether a page's request only reads. amt_screenshot is read-only to amt-mcp but opens the host's one KVM session, so it is not let through."""
    if method == "GET":
        return True
    if method != "POST" or path not in ("/api/call", "/api/embed/key", "/api/fleet/refresh"):
        return False
    if path != "/api/call":
        return True
    try:
        call = json.loads(body)
        tool, arguments = call["tool"], call["arguments"]
        read_only = mcp_client.TOOLS[tool][1]
        return (read_only and tool != "amt_screenshot") or arguments.get("action") in READ_ACTIONS
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


def write_guard(stopped):
    """A `before` for open_built: every request of the context goes through is_read, and one that is no read is aborted and noted in `stopped`."""
    def on(ctx):
        def judge(route):
            r = route.request
            path = urllib.parse.urlsplit(r.url).path
            if is_read(r.method, path, r.post_data if r.method == "POST" else None):
                return route.continue_()
            stopped.append(f"{r.method} {path}")
            route.abort()
        ctx.route("**/*", judge)
    return on


def render(browser, console, cm, spec, th, w, stats):
    """One render of one page (a live_spec entry): its failures, with the ceiling left out and any stopped write added."""
    stopped = []
    fails = V.verify_render(browser, console, None, cm, spec, th, w, stats, before=write_guard(stopped), in_flight=False, wait_ms=WAIT_MS)
    return [f for f in fails if f[3] != "page-height"] + [(spec[0], th, w, "write-stopped", s) for s in stopped]


def run(browser, console, device, widths=V.WIDTHS, themes=V.THEMES, pages=V.PAGES):
    """Every page at every width in both themes. A page that does not settle is a failure, never a skip."""
    cm, stats, fails = V.check_mockups(), dict.fromkeys(STATS, 0), []
    for spec in (live_spec(s, device) for s in pages):
        for th in themes:
            for w in widths:
                try:
                    fails += render(browser, console, cm, spec, th, w, stats)
                except V.sync_api.Error as ex:
                    fails.append((spec[0], th, w, "did-not-settle", type(ex).__name__, str(ex)[:160]))
    if stats["renders"] != len(pages) * len(themes) * len(widths):
        fails.append(("run", "", 0, "renders-missing", stats["renders"], len(pages) * len(themes) * len(widths)))
    return stats, fails


# ============================== the probe passkey ============================================================================================

REMOVE = r'''
import json, os, sys
p, name = sys.argv[1], sys.stdin.read().strip()
keys = json.load(open(p))
left = [k for k in keys if k.get("name") != name]
if name and len(left) == len(keys) - 1:
    fd = os.open(p + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(left, fh)
    os.replace(p + ".new", p)
print(len(keys) - len(left), len(left))
'''


def sign_in(browser, origin, name, admin):
    """A session on the deployed console: a virtual authenticator enrolls the passkey `name` with a one-time code. Returns (context, page, cookie)."""
    code, digest = admin.mint_enroll_code()
    admin.deliver_enroll(digest, int(time.time()) + 600)
    ctx = browser.new_context(viewport={"width": 1024, "height": 900})
    pg = ctx.new_page()
    cdp = ctx.new_cdp_session(pg)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                                                              "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
    pg.goto(origin + "/signin")
    pg.evaluate("() => document.documentElement.setAttribute('data-auth', 'enroll')")
    pg.evaluate("c => document.querySelectorAll('#enroll-code input').forEach((el, i) => { el.value = c.slice(i * 4, i * 4 + 4); })", code)
    pg.fill("#pkname", name)
    pg.click("#enroll-go")
    pg.wait_for_url(origin + "/", timeout=20000)
    return ctx, pg, next(c["value"] for c in ctx.cookies() if c["name"] == "amt_console_session")


def _keys_file(code, admin, stdin=None):
    return admin._nas(f"python3 -c {shlex.quote(code)} {shlex.quote(admin.NAS_DIR + '/console-data/passkeys.json')}", stdin)


def passkey_ids(admin):
    """The ids of the enrolled passkeys, in the file's order. An id is public; no key material is read back."""
    return _keys_file("import json, sys; print(*(k['id'] for k in json.load(open(sys.argv[1]))))", admin).split()


def remove_passkey(name, admin):
    """Takes the one passkey of that exact name out of the console's file, which it reads on every use. (removed, left)"""
    gone, left = _keys_file(REMOVE, admin, name + "\n").split()
    return int(gone), int(left)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run the built-client verifier on a deployed console.")
    ap.add_argument("--origin", required=True, help="the console's https origin")
    ap.add_argument("--device", required=True, help="the key of a registered server")
    ap.add_argument("--out", required=True, type=Path, help="the JSON file for the result")
    args = ap.parse_args(argv)
    import amt_admin
    origin, name, started = args.origin.rstrip("/"), f"live-verify probe {time.strftime('%Y-%m-%d %H:%M:%S')} (remove)", time.time()
    before = passkey_ids(amt_admin)
    with V.sync_api.sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            _ctx, pg, cookie = sign_in(browser, origin, name, amt_admin)
            console = types.SimpleNamespace(origin=origin, host=urllib.parse.urlsplit(origin).hostname, cookie=cookie)
            stats, fails = run(browser, console, args.device)
            pg.goto(origin + "/settings")
            pg.wait_for_function("() => window.amtc && window.amtc.csrf", timeout=15000)
            pg.evaluate("() => window.amtc.post('/auth/signout')")
        finally:
            browser.close()
            gone, left = remove_passkey(name, amt_admin)
            clean = gone == 1 and passkey_ids(amt_admin) == before
            print(f"probe passkey: removed {gone}, {left} left, the list is {'as it was' if clean else 'NOT as it was before the run: look at it'}")
    args.out.write_text(json.dumps({"origin": origin, "device": args.device, "stats": stats, "fails": [repr(f)[:400] for f in fails],
                                    "passkeys_as_before": clean, "seconds": round(time.time() - started)}, indent=1) + "\n")
    print("stats", json.dumps(stats))
    print("FAILS", len(fails))
    for f in fails[:120]:
        print("  ", repr(f)[:400])
    return 1 if fails or not clean else 0


if __name__ == "__main__":
    sys.exit(main())
