"""Every data-session value the console can paint has a row in the verifier's state table.

check_mockups.STATE_BG maps each [data-session] value to the token it must paint, and a value with no row is a verifier failure (state-unknown). The
suite's world holds the KVM, so the free-KVM chip (status.js, value 'free') never rendered there and its missing row showed only on a deployed console.
This scan reads the literal values out of the static client, so a new chip state with no row fails here."""
import re

from console_fakes import check_mockups
from test_console_verifier import CONSOLE

PATTERNS = [  # an h() attribute as a literal or as a choice of two, a setAttribute call, and a static HTML attribute
    re.compile(r"'data-session'\s*:\s*'([a-z_]+)'"),
    re.compile(r"'data-session'\s*:\s*[^,}]*\?\s*'([a-z_]+)'\s*:\s*'([a-z_]+)'"),
    re.compile(r"setAttribute\(\s*'data-session'\s*,\s*'([a-z_]+)'\s*\)"),
    re.compile(r'data-session="([a-z_]+)"'),
]


def test_every_session_value_the_client_paints_has_a_state_row():
    found = set()
    for path in [*(CONSOLE / "static").glob("*.js"), *(CONSOLE / "pages").glob("*.html")]:
        text = path.read_text(encoding="utf-8")
        found.update(g for pat in PATTERNS for m in pat.finditer(text) for g in m.groups())
    assert {"held_console", "free", "sol_free", "held_other"} <= found, sorted(found)      # the scan sees each way the client writes one
    assert sorted(found - set(check_mockups().STATE_BG["data-session"])) == []
