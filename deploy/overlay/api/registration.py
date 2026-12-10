"""Registration gate for the Flowsint API.

Closes or restricts ``POST /api/auth/register`` without touching upstream. Two environment
variables are read fresh on every request, so flipping the gate needs only an env change and a
container restart, not a code deploy:

- ``FLOWSINT_REGISTRATION`` = ``open`` | ``closed`` | ``allowlist``. Default is ``open``, which
  keeps the current behaviour exactly (nothing changes until the variable is set).
- ``FLOWSINT_REGISTRATION_ALLOWLIST`` = comma-separated email addresses, consulted only when the
  mode is ``allowlist``. Matching is case-insensitive and whitespace-tolerant.

The allowlist is never logged or returned to the client; the only observable difference between
``closed`` and a non-matching address is the same generic "registration is closed" refusal. An
unrecognised non-empty mode fails closed (registration is refused) so a typo cannot leave
registration open by accident; only the unset/empty case defaults to open.

This module is self-contained (stdlib only) so the deploy patch can append it verbatim into
``flowsint-core``'s auth service, where ``flowsint-api`` cannot be imported.
"""

import os

MODE_OPEN = "open"
MODE_CLOSED = "closed"
MODE_ALLOWLIST = "allowlist"
_VALID_MODES = frozenset({MODE_OPEN, MODE_CLOSED, MODE_ALLOWLIST})

CLOSED_MESSAGE = "Registration is closed"


def registration_mode() -> str:
    """Return the effective mode, lowercased and stripped.

    Empty/unset is ``open`` (the safe default that preserves current behaviour). A non-empty value
    that is not one of the three recognised modes fails closed.
    """
    raw = (os.environ.get("FLOWSINT_REGISTRATION") or "").strip().lower()
    if raw == "":
        return MODE_OPEN
    if raw not in _VALID_MODES:
        return MODE_CLOSED
    return raw


def _allowlist() -> frozenset[str]:
    """Return the parsed allowlist: lowercased, de-duplicated, blank entries dropped."""
    raw = os.environ.get("FLOWSINT_REGISTRATION_ALLOWLIST") or ""
    return frozenset(e.strip().lower() for e in raw.split(",") if e.strip())


def registration_allowed(email: str) -> bool:
    """Return whether ``email`` may register under the current gate.

    Pure and side-effect free: never raises, never logs, never leaks the allowlist.
    """
    mode = registration_mode()
    if mode == MODE_CLOSED:
        return False
    if mode == MODE_ALLOWLIST:
        return (email or "").strip().lower() in _allowlist()
    return True


class RegistrationNotAllowed(Exception):
    """Raised by the auth service when the registration gate refuses an address."""

    def __init__(self, message: str = CLOSED_MESSAGE):
        super().__init__(message)
