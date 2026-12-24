"""Registration gate for the Flowsint API.

Closes or restricts ``POST /api/auth/register`` without touching upstream. Two environment
variables are read fresh on every request, so flipping the gate needs only an env change and a
container restart, not a code deploy:

- ``FLOWSINT_REGISTRATION`` = ``open`` | ``closed`` | ``allowlist``. Default is ``open``, which
  keeps the current behaviour exactly (nothing changes until the variable is set).
- ``FLOWSINT_REGISTRATION_ALLOWLIST`` = comma-separated email addresses, consulted only when the
  mode is ``allowlist``. Matching is case-insensitive on ASCII only, whitespace-tolerant, and a
  non-ASCII address is always refused.

The allowlist is never logged or returned to the client; every refused address gets the same
generic "registration is closed" message. Two residual observability gaps remain by design, and
neither is fixed here:

- An address on the allowlist that is *already registered* gets a 400 ("email already registered")
  from the route, while a non-member gets 403, so a caller who already owns an address can still
  tell it is allowlisted.
- No rate limiting is added, so a determined caller can distinguish "closed" from "not on the
  allowlist" by repeated attempts. This gate limits *who* can register, not how fast they can
  probe it.

An unrecognised non-empty mode fails closed (registration is refused) so a typo cannot leave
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


def _ascii_fold(value: str) -> str | None:
    """Return the ASCII-lowercased, stripped value, or ``None`` if it is not pure ASCII.

    ``str.lower()`` maps some Unicode code points onto ASCII letters (e.g. U+212A KELVIN SIGN
    folds to ``k``), so a non-ASCII lookalike could otherwise match an allowlist entry. Refusing
    non-ASCII addresses closes that hole: the gate never normalises beyond the ASCII range.
    """
    value = (value or "").strip()
    if not value.isascii():
        return None
    return value.lower()


def _allowlist() -> frozenset[str]:
    """Return the parsed allowlist: ASCII-folded, de-duplicated, blank and non-ASCII entries dropped."""
    raw = os.environ.get("FLOWSINT_REGISTRATION_ALLOWLIST") or ""
    folded = (_ascii_fold(e) for e in raw.split(","))
    return frozenset(f for f in folded if f)


def registration_allowed(email: str) -> bool:
    """Return whether ``email`` may register under the current gate.

    Pure and side-effect free: never raises, never logs, never leaks the allowlist.
    """
    mode = registration_mode()
    if mode == MODE_CLOSED:
        return False
    if mode == MODE_ALLOWLIST:
        folded = _ascii_fold(email)
        return folded is not None and folded in _allowlist()
    return True


class RegistrationNotAllowed(Exception):
    """Raised by the auth service when the registration gate refuses an address."""

    def __init__(self, message: str = CLOSED_MESSAGE):
        super().__init__(message)
