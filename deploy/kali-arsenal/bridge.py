"""Guardrailed HTTP bridge for the shared Kali Arsenal container.

Security properties:
- Fails closed if KALI_ARSENAL_TOKEN is unset (all /run and /tools requests return 503).
- Constant-time Bearer token authentication (hmac.compare_digest).
- Strict tool allowlist — ZERO shell=True, ZERO arbitrary command execution.
- Strict regex validation on every target argument + hard timeouts + output caps.
- Active scanners (nuclei, nikto, nmap) require explicit `authorized: true`.
"""

import hmac
import json
import os
import re
import shutil
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple

HOST = os.environ.get("KALI_BRIDGE_HOST", "0.0.0.0")
PORT = int(os.environ.get("KALI_BRIDGE_PORT", "8499"))
MAX_BODY_BYTES = 16 * 1024
MAX_OUTPUT_CHARS = 60_000

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}$")
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
IP_OR_DOMAIN_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9.-]{3,253})$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9._:-]{3,253}(?:/[^\s\"'`$;|&<>]*)?$")
QUERY_RE = re.compile(r"^[A-Za-z0-9 ._:/-]{2,80}$")

PASSIVE_TOOLS = {"holehe", "dnstwist", "searchsploit"}
ACTIVE_TOOLS = {"nuclei", "nikto", "nmap"}
ALLOWED_TOOLS = PASSIVE_TOOLS | ACTIVE_TOOLS


def _parse_holehe_stdout(stdout: str) -> List[str]:
    """Extract confirmed registered sites from holehe output (`[+] site.com`)."""
    sites: List[str] = []
    seen = set()
    for line in stdout.splitlines():
        s = line.strip()
        if s.startswith("[+]"):
            site = s[3:].strip().split()[0].strip().lower()
            if site and "." in site and site not in seen:
                seen.add(site)
                sites.append(site)
    return sites


def build_command(tool: str, target: str, authorized: bool = False) -> Tuple[List[str], int]:
    """Validate tool & target and return (argv, timeout_seconds) or raise ValueError."""
    tool = (tool or "").strip().lower()
    target = (target or "").strip()
    if tool not in ALLOWED_TOOLS:
        raise ValueError(f"Tool '{tool}' is not in the allowlist ({sorted(ALLOWED_TOOLS)}).")
    if tool in ACTIVE_TOOLS and not authorized:
        raise ValueError(f"Tool '{tool}' is an active scanner and requires authorized=true.")

    if tool == "holehe":
        if not EMAIL_RE.match(target):
            raise ValueError("Invalid email target for holehe.")
        return ["holehe", "--only-used", "--no-color", "--no-clear", target], 60

    if tool == "dnstwist":
        if not DOMAIN_RE.match(target):
            raise ValueError("Invalid domain target for dnstwist.")
        return ["dnstwist", "--registered", "--format", "json", target], 90

    if tool == "searchsploit":
        if not QUERY_RE.match(target):
            raise ValueError("Invalid query for searchsploit.")
        return ["searchsploit", "--json", target], 30

    if tool == "nuclei":
        if not URL_RE.match(target):
            raise ValueError("Invalid URL target for nuclei (must start with http:// or https://).")
        return ["nuclei", "-u", target, "-silent", "-jsonl", "-severity", "low,medium,high,critical", "-timeout", "10"], 90

    if tool == "nikto":
        if not URL_RE.match(target):
            raise ValueError("Invalid URL target for nikto.")
        return ["nikto", "-h", target, "-maxtime", "60s", "-nointeractive"], 75

    if tool == "nmap":
        if not IP_OR_DOMAIN_RE.match(target):
            raise ValueError("Invalid host/IP target for nmap.")
        return ["nmap", "-sV", "--top-ports", "100", "-T4", "--open", target], 90

    raise ValueError(f"Unhandled tool: {tool}")


def run_tool(tool: str, target: str, authorized: bool = False) -> Dict[str, Any]:
    argv, timeout = build_command(tool, target, authorized=authorized)
    if not shutil.which(argv[0]):
        raise RuntimeError(f"Binary '{argv[0]}' not found in PATH.")

    proc = subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    stdout = (proc.stdout or "")[:MAX_OUTPUT_CHARS]
    stderr = (proc.stderr or "")[:4000]
    parsed: Any = None

    if tool == "holehe":
        parsed = {"sites": _parse_holehe_stdout(stdout)}
    elif tool == "dnstwist":
        try:
            data = json.loads(stdout)
            parsed = data[:60] if isinstance(data, list) else data
        except Exception:
            parsed = []
    elif tool == "searchsploit":
        try:
            data = json.loads(stdout)
            exploits = data.get("RESULTS_EXPLOIT") or []
            parsed = exploits[:25]
        except Exception:
            parsed = []
    elif tool == "nuclei":
        items = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except Exception:
                pass
            if len(items) >= 50:
                break
        parsed = items

    return {
        "ok": proc.returncode == 0 or bool(parsed),
        "tool": tool,
        "target": target,
        "returncode": proc.returncode,
        "parsed": parsed,
        "stdout": stdout if parsed is None else "",
        "stderr": stderr,
    }


def _available_tools() -> Dict[str, bool]:
    return {t: bool(shutil.which(t)) for t in sorted(ALLOWED_TOOLS)}


class BridgeHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return  # Keep container logs quiet; never log tokens

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _check_auth(self) -> bool:
        expected = os.environ.get("KALI_ARSENAL_TOKEN", "").strip()
        if not expected:
            self._send_json(503, {"error": "KALI_ARSENAL_TOKEN is not configured on kali-arsenal."})
            return False
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._send_json(401, {"error": "Missing Bearer token."})
            return False
        got = auth[7:].strip()
        if not hmac.compare_digest(got, expected):
            self._send_json(403, {"error": "Invalid Bearer token."})
            return False
        return True

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"ok": True, "tools": _available_tools()})
            return
        if self.path == "/tools":
            if not self._check_auth():
                return
            custom = []
            custom_dir = "/opt/custom-tools/bin"
            if os.path.isdir(custom_dir):
                custom = sorted(os.listdir(custom_dir))[:100]
            self._send_json(
                200,
                {
                    "passive": sorted(PASSIVE_TOOLS),
                    "active": sorted(ACTIVE_TOOLS),
                    "installed": _available_tools(),
                    "custom_bin": custom,
                },
            )
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/run":
            self._send_json(404, {"error": "Not found"})
            return
        if not self._check_auth():
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(400, {"error": "Request body empty or too large"})
            return
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        tool = str(body.get("tool") or "")
        target = str(body.get("target") or "")
        authorized = bool(body.get("authorized", False))

        try:
            res = run_tool(tool, target, authorized=authorized)
            self._send_json(200, res)
        except ValueError as e:
            self._send_json(400, {"error": str(e)})
        except subprocess.TimeoutExpired:
            self._send_json(504, {"error": f"{tool} timed out"})
        except Exception as e:
            self._send_json(500, {"error": str(e)})


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), BridgeHandler)
    print(f"kali-arsenal bridge listening on {HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
