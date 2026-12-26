"""live_verify.py, the verifier's run on a deployed console, held here against the suite's own console with no session on the host."""
import json
import subprocess
import sys
import types

import pytest

import live_verify as L
import server
import test_console_verifier as V
from test_console_embed import hosts, viewer  # noqa: F401 - fixtures
from test_console_embed_browser import seat, sent_writes
from test_console_fleet import KEY
from test_console_fleet_browser import browser, open_page  # noqa: F401 - fixtures
from test_console_verifier import vw  # noqa: F401 - fixture

SPECS = {s[0]: s for s in V.PAGES}
TABS = [("console", "#kvm-screen"), ("serial", "#sol-screen")]


@pytest.fixture()
def idle(vw, hosts):  # noqa: F811
    """The verifier's world with nothing held: no mirror and no terminal, as on most live hosts."""
    seat(vw, hosts, "m", "free")
    seat(vw, hosts, "s", "free")
    return vw


# -- why the run of 2026-10-22 timed out on Console and Serial ------------------------------------------------------------------

@pytest.mark.parametrize("name,screen", TABS)
def test_with_no_session_the_screen_says_so_and_no_frame_or_strip_ever_comes(browser, idle, name, screen):
    ctx, pg = open_page(browser, idle, SPECS[name][1])
    try:
        pg.wait_for_selector(f'{screen} [data-screen-state="stopped"]')
        pg.clock.run_for(60_000)                                  # a minute of the page's own polling
        assert pg.query_selector_all(f"{screen} iframe") == [] and pg.is_hidden("#agent-strip")
        assert pg.inner_text(f"{screen} [data-screen-state]").startswith("No ")
    finally:
        ctx.close()


@pytest.mark.parametrize("name,screen", TABS)
def test_a_screen_is_ready_at_its_frame_or_at_a_reason_and_not_while_it_reads_or_fails(browser, name, screen):
    ready = L.live_spec(SPECS[name], "alpha")[2]
    pg = browser.new_page()
    try:
        def shown(inner):
            pg.set_content(f'<div id="{screen[1:]}">{inner}</div>')
            return pg.query_selector(ready) is not None
        assert shown("<iframe></iframe>")
        assert [s for s in ("stopped", "other", "consent", "unreachable", "loading", "connecting", "unknown", "error") if shown(f'<p data-screen-state="{s}"></p>')] \
            == ["stopped", "other", "consent", "unreachable"]
    finally:
        pg.close()


# -- the live run on that world ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", list(SPECS))
def test_every_page_passes_the_live_run_with_no_session_held_and_sends_no_write(browser, idle, fake_amt, name):
    since = len(fake_amt.calls)
    stats, fails = L.run(browser, idle, KEY, widths=[360, 1024], themes=["light"], pages=[SPECS[name]])
    assert fails == [] and stats["renders"] == 2 and stats["axe"] and stats["targets"] and stats["text"] and stats["sheets"] == 0
    assert sent_writes(fake_amt, since) == []


@pytest.mark.parametrize("name,screen", TABS)
def test_a_held_session_with_a_call_in_flight_still_passes(browser, vw, name, screen):  # noqa: F811
    assert L.run(browser, vw, KEY, widths=[1024], themes=["dark"], pages=[SPECS[name]])[1] == []


def test_a_page_that_never_settles_is_a_failure_and_the_run_goes_on(browser, idle, monkeypatch):
    monkeypatch.setattr(L, "WAIT_MS", 300)
    never = ("settings", "/settings", "#not-there", True)
    stats, fails = L.run(browser, idle, KEY, widths=[1024], themes=["light"], pages=[never, SPECS["settings"]])
    assert [f[:4] for f in fails] == [("settings", "light", 1024, "did-not-settle"), ("run", "", 0, "renders-missing")] and stats["renders"] == 1
    assert "300ms" in fails[0][5]                                 # the live run's own wait, not the suite's


def test_the_wait_outlasts_the_consoles_own_limit_on_a_call():
    """On 2026-12-25 a good inventory read took 26.5 s on a live host, and the 25 s wait called the page dead. Past this limit the page has its answer."""
    assert L.WAIT_MS >= (server.Config().mcp_timeout + 5) * 1000


def test_the_height_ceiling_alone_is_left_out(browser, monkeypatch):
    monkeypatch.setattr(V, "verify_render", lambda *a, **k: [("status", "light", 360, "page-height", 10368), ("status", "light", 360, "overflow", 420)])
    assert L.render(browser, None, None, SPECS["status"], "light", 360, {}) == [("status", "light", 360, "overflow", 420)]


def test_a_live_entry_names_the_registered_server_and_opens_no_sheet():
    live = [L.live_spec(s, "alpha") for s in V.PAGES]
    assert [s[1] for s in live if KEY in s[1]] == [] and sum("/server/alpha" in s[1] for s in live) == 9
    assert not any(s[3] for s in live) and [s[2] for s in live if s[0] not in L.SCREENS] == [s[2] for s in V.PAGES if s[0] not in L.SCREENS]


# -- the write guard ----------------------------------------------------------------------------------------------------------------

def call(tool, **arguments):
    return "POST", "/api/call", json.dumps({"tool": tool, "arguments": arguments})


@pytest.mark.parametrize("request_", [("GET", "/api/fleet", None), ("POST", "/api/embed/key", "{}"), ("POST", "/api/fleet/refresh", "{}"), call("amt_logs", device="a"),
                                      call("amt_wsman_get", device="a"), call("amt_images", action="list"), call("amt_ider", device="a", action="status")])
def test_a_read_passes_the_guard(request_):
    assert L.is_read(*request_)


@pytest.mark.parametrize("request_", [
    call("amt_power", device="a", action="restart", confirmed=True), call("amt_mirror_link", device="a", action="stop"), call("amt_images", action="delete", confirmed=True),
    call("amt_screenshot", device="a"), call("amt_unknown"), ("POST", "/api/call", "not json"), ("POST", "/api/call", None), ("POST", "/api/call", "[]"),
    ("POST", "/api/call", '{"tool": [], "arguments": {}}'), ("POST", "/api/call", '{"tool": "amt_ider", "arguments": 3}'),
    ("POST", "/api/sequence", "{}"), ("POST", "/api/passkeys/verify", "{}"), ("POST", "/auth/signout", "{}"), ("DELETE", "/api/fleet", None),
    ("DELETE", "/api/embed/key", None), ("PUT", *call("amt_logs", device="a")[1:])])
def test_anything_else_is_stopped(request_):
    assert not L.is_read(*request_)


def test_a_write_from_a_page_never_leaves_the_browser_and_counts_as_a_failure(browser, idle, fake_amt, monkeypatch):
    real = V.disabled_fails

    def with_a_write(pg, *a):
        pg.evaluate("k => window.amtc.post('/api/call', { tool: 'amt_power', arguments: { device: k, action: 'restart', confirmed: true } }).catch(() => 0)", KEY)
        return real(pg, *a)
    monkeypatch.setattr(V, "disabled_fails", with_a_write)
    since = len(fake_amt.calls)
    _stats, fails = L.run(browser, idle, KEY, widths=[1440], themes=["light"], pages=[SPECS["settings"]])
    assert ("settings", "light", 1440, "write-stopped", "POST /api/call") in fails and sent_writes(fake_amt, since) == []


def test_a_guarded_sign_in_page_is_guarded_from_its_first_request(browser, idle):
    stopped = []
    ctx, pg = V.open_built(browser, idle, *SPECS["signin"][:3], 1024, "light", before=L.write_guard(stopped), in_flight=False)
    try:
        assert pg.evaluate("() => fetch('/auth/signin/options', { method: 'POST' }).then(() => 'sent', () => 'stopped')") == "stopped"
        assert stopped == ["POST /auth/signin/options"]
    finally:
        ctx.close()


# -- the probe passkey ---------------------------------------------------------------------------------------------------------------

def test_the_probe_passkey_goes_by_its_exact_name_and_no_other_does(tmp_path):
    data = tmp_path / "console-data"
    data.mkdir()
    path, name = data / "passkeys.json", "live-verify probe 1 (remove)"
    keys = [{"id": "1", "name": "phone"}, {"id": "2", "name": name}, {"id": "3", "name": name + " b"}]
    path.write_text(json.dumps(keys))

    def nas(command, stdin=None):
        return subprocess.run(command.replace("python3", sys.executable, 1), shell=True, input=stdin, capture_output=True, text=True, check=True).stdout
    admin = types.SimpleNamespace(NAS_DIR=str(tmp_path), _nas=nas)
    assert L.remove_passkey(name, admin) == (1, 2)
    assert json.loads(path.read_text()) == [keys[0], keys[2]] and path.stat().st_mode & 0o777 == 0o600
    before = path.read_bytes()
    assert L.passkey_ids(admin) == ["1", "3"]
    assert L.remove_passkey(name, admin) == (0, 2) and L.remove_passkey("", admin)[0] == 0 and path.read_bytes() == before
    path.write_text(json.dumps([keys[1], keys[1]]))
    assert L.remove_passkey(name, admin) == (2, 0) and len(json.loads(path.read_text())) == 2      # two of one name: not ours to choose


@pytest.fixture()
def deployed(monkeypatch, tmp_path):
    """main() with the browser, the admin script and the sign-in stood in for; `log` holds the order of what it did."""
    log, page = [], types.SimpleNamespace(goto=lambda u: log.append(u), wait_for_function=lambda *a, **k: None, evaluate=lambda js: log.append("signed out"))
    launched = types.SimpleNamespace(close=lambda: log.append("closed"))

    class Playwright:
        def __enter__(self): return types.SimpleNamespace(chromium=types.SimpleNamespace(launch=lambda: launched))
        def __exit__(self, *a): return False
    monkeypatch.setattr(V.sync_api, "sync_playwright", Playwright)
    monkeypatch.setattr(L, "sign_in", lambda b, origin, name, admin: (log.append(name), (None, page, "COOKIE-SENTINEL"))[1])
    monkeypatch.setattr(L, "remove_passkey", lambda name, admin: (log.append("remove " + name), (1, 4))[1])
    monkeypatch.setattr(L, "passkey_ids", lambda admin: (log.append("ids"), ["a", "b"])[1])
    return types.SimpleNamespace(log=log, out=tmp_path / "out.json", argv=["--origin", "https://amt-console.example.com/", "--device", "alpha", "--out", str(tmp_path / "out.json")])


@pytest.mark.parametrize("fails,rc", [([], 0), ([("status", "light", 360, "overflow", 1)], 1)])
def test_the_run_signs_out_takes_its_passkey_back_and_says_how_many_failed(deployed, monkeypatch, capsys, fails, rc):
    seen = []
    monkeypatch.setattr(L, "run", lambda b, console, device: (seen.append((console.origin, console.host, console.cookie, device)), ({"renders": 120}, fails))[1])
    assert L.main(deployed.argv) == rc
    assert seen == [("https://amt-console.example.com", "amt-console.example.com", "COOKIE-SENTINEL", "alpha")]
    name = deployed.log[1]
    assert deployed.log == ["ids", name, "https://amt-console.example.com/settings", "signed out", "closed", "remove " + name, "ids"]
    out, printed = deployed.out.read_text(), capsys.readouterr().out
    assert len(json.loads(out)["fails"]) == len(fails) and f"FAILS {len(fails)}\n" in printed and "COOKIE-SENTINEL" not in out + printed


def test_a_run_that_breaks_still_takes_its_passkey_back(deployed, monkeypatch):
    monkeypatch.setattr(L, "run", lambda *a: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        L.main(deployed.argv)
    assert deployed.log[-3:] == ["closed", "remove " + deployed.log[1], "ids"]


@pytest.mark.parametrize("removed,after", [((0, 5), ["a", "b"]), ((1, 4), ["a"]), ((1, 4), ["a", "b", "c"])])
def test_a_passkey_list_that_is_not_as_before_is_no_clean_run(deployed, monkeypatch, capsys, removed, after):
    lists = iter([["a", "b"], after])
    monkeypatch.setattr(L, "run", lambda *a: ({"renders": 120}, []))
    monkeypatch.setattr(L, "remove_passkey", lambda *a: removed)
    monkeypatch.setattr(L, "passkey_ids", lambda admin: next(lists))
    assert L.main(deployed.argv) == 1 and "NOT as it was" in capsys.readouterr().out
