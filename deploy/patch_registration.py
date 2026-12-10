"""Close or restrict POST /api/auth/register via FLOWSINT_REGISTRATION.

Wires the gate module (overlay/api/registration.py) into two places, so registration is refused
both at the HTTP route and inside the service itself (defence in depth for any future caller):

- /app/flowsint-api/app/api/routes/auth.py: the register route returns 403 before touching the
  database, and maps the service's RegistrationNotAllowed to 403 as well.
- /app/flowsint-core/src/flowsint_core/core/services/auth_service.py: AuthService.register itself
  raises RegistrationNotAllowed when the gate refuses the address.

The gate logic is appended verbatim from overlay/api/registration.py (single source of truth), so
the route and the service can never drift. Fails the build loudly if either upstream anchor line
changes.
"""
import os
import pathlib

ROOT = pathlib.Path(os.environ.get("FLOWSINT_APP_ROOT", "/app"))

# The canonical gate module. In the image build it is copied next to this script as
# /tmp/registration.py; when run from the repo (tests/CI) it lives under deploy/overlay/api/.
_reg = pathlib.Path("/tmp/registration.py")
if not _reg.exists():
    _reg = pathlib.Path(__file__).resolve().parent / "overlay" / "api" / "registration.py"
_reg_src = _reg.read_text()

# 1) Patch the route: import the gate, refuse early, and map the service exception to 403.
route = ROOT / "flowsint-api" / "app" / "api" / "routes" / "auth.py"
s = route.read_text()
assert "registration_allowed" not in s, "auth.py already patched"
import_anchor = (
    "from flowsint_core.core.services import (\n"
    "    AuthenticationError,\n"
    "    ConflictError,\n"
    "    DatabaseError,\n"
    "    create_auth_service,\n"
    ")\n"
)
assert s.count(import_anchor) == 1, "upstream auth.py imports changed; review this patch"
s = s.replace(
    import_anchor,
    import_anchor
    + "from flowsint_core.core.services.auth_service import (\n"
    "    RegistrationNotAllowed,\n"
    "    registration_allowed,\n"
    ")\n",
)
register_anchor = (
    "    service = create_auth_service(db)\n"
    "    try:\n"
    "        return service.register(user.email, user.password)\n"
)
assert s.count(register_anchor) == 1, "upstream auth.py register route changed; review this patch"
s = s.replace(
    register_anchor,
    "    if not registration_allowed(user.email):\n"
    '        raise HTTPException(status_code=403, detail="Registration is closed")\n'
    + register_anchor,
)
conflict_anchor = (
    "    except ConflictError:\n"
    '        raise HTTPException(status_code=400, detail="Email already registered")\n'
)
assert s.count(conflict_anchor) == 1, "upstream auth.py conflict handler changed; review this patch"
s = s.replace(
    conflict_anchor,
    conflict_anchor
    + "    except RegistrationNotAllowed:\n"
    '        raise HTTPException(status_code=403, detail="Registration is closed")\n',
)
route.write_text(s)

# 2) Patch the service so register() itself refuses when the gate is closed.
svc = ROOT / "flowsint-core" / "src" / "flowsint_core" / "core" / "services" / "auth_service.py"
t = svc.read_text()
assert "registration_allowed" not in t, "auth_service.py already patched"
svc_anchor = (
    "    def register(self, email: str, password: str) -> Dict[str, Any]:\n"
    "        existing_user = self._profile_repo.get_by_email(email)\n"
)
assert t.count(svc_anchor) == 1, "upstream auth_service.py register changed; review this patch"
t = t.replace(
    svc_anchor,
    "    def register(self, email: str, password: str) -> Dict[str, Any]:\n"
    "        if not registration_allowed(email):\n"
    "            raise RegistrationNotAllowed()\n"
    + svc_anchor,
)
t += "\n\n# ---- appended by deploy/patch_registration.py ----\n" + _reg_src + "\n"
svc.write_text(t)

print("patched", route, "and", svc)
