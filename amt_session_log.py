"""The log lines of a redirection session (KVM, SOL, IDE-R), for the read side and the write side alike."""
from __future__ import annotations

import logging
import time

log = logging.getLogger("amt_mcp.session_log")


class LoggedSession:
    """Log lines for a redirection session: its connect, its failure and its close. They sit here and not
    in ``amt_kvm``, whose engine changes only with a test against a real host. Never what is typed or read."""
    log_device = "unknown"

    def connect(self):
        kind, started = type(self).__mro__[2].__name__, time.monotonic()
        try:
            super().connect()
        except Exception as ex:
            log.warning("redirection connect device=%s session=%s outcome=failed ms=%d error=%s", self.log_device, kind,
                        (time.monotonic() - started) * 1000, type(ex).__name__)
            raise
        log.info("redirection connect device=%s session=%s outcome=ok ms=%d", self.log_device, kind,
                 (time.monotonic() - started) * 1000)

    def close(self):
        if getattr(self, "s", None):
            log.info("redirection closed device=%s", self.log_device)
        super().close()

    def _fail(self, reason):
        log.warning("redirection failed device=%s reason=%s", self.log_device, reason)   # one of the engine's own codes
        super()._fail(reason)
