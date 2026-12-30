"""Guardrailed HTTP bridge for the shared Kali Arsenal container.

Security properties:
- Fails closed if KALI_ARSENAL_TOKEN is unset (all /run and /tools requests return 503).
- Constant-time Bearer token authentication (hmac.compare_digest).
- Strict tool allowlist — ZERO shell=True, ZERO arbitrary command execution.
- Strict regex validation on every target argument + hard timeouts + output caps.
- Active scanners (nuclei, nikto, nmap) require explicit `authorized: true`.
"""

import hmac
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

HOST = os.environ.get("KALI_BRIDGE_HOST", "0.0.0.0")
PORT = int(os.environ.get("KALI_BRIDGE_PORT", "8499"))
MAX_BODY_BYTES = 16 * 1024
MAX_RECON_BODY_BYTES = 128 * 1024
MAX_OUTPUT_CHARS = 60_000

SUBFINDER_BIN = "subfinder"
DNSX_BIN = "dnsx"
PD_HTTPX_BIN = "/usr/local/bin/pd-httpx"
NAABU_BIN = "naabu"

DEFAULT_MAX_HOSTS = 250
MAX_ALLOWED_HOSTS = 1000
MAX_NAABU_IPS = 100
DEFAULT_RECON_TIMEOUT = 90
MIN_RECON_TIMEOUT = 10
MAX_RECON_TIMEOUT = 300

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}$")
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
IP_OR_DOMAIN_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9.-]{3,253})$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9._:-]{3,253}(?:/[^\s\"'`$;|&<>]*)?$")
QUERY_RE = re.compile(r"^[A-Za-z0-9 ._:/-]{2,80}$")
IIS_INDICATOR_RE = re.compile(
    r"\b(?:microsoft-iis|iis(?:/\d+)?|asp\.net|aspnet|exchange|owa|ecp|x-aspnet-version)\b",
    re.IGNORECASE,
)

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


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _clamp_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, num))


def _remaining_timeout(deadline: float, cap: int) -> int:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired("recon_sweep", cap)
    return max(1, min(cap, int(remaining)))


def parse_and_validate_targets(raw_target: str, max_hosts: int = DEFAULT_MAX_HOSTS) -> Tuple[List[str], bool]:
    """Validate a domain or newline/comma-separated hostname list.

    Returns (deduplicated_hosts, is_single_root_domain).
    Raises ValueError on any invalid hostname or empty input.
    """
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError("Target domain or hostname list is required.")
    cap = _clamp_int(max_hosts, DEFAULT_MAX_HOSTS, 1, MAX_ALLOWED_HOSTS)
    tokens = [t.strip().lower().rstrip(".") for t in re.split(r"[\r\n,]+", raw_target) if t.strip()]
    if not tokens:
        raise ValueError("Target domain or hostname list is required.")

    hosts: List[str] = []
    seen = set()
    for tok in tokens:
        if not DOMAIN_RE.match(tok):
            raise ValueError(f"Invalid hostname or domain: {tok!r}")
        if tok not in seen:
            seen.add(tok)
            hosts.append(tok)
        if len(hosts) >= cap:
            break
    return hosts, len(hosts) == 1


def _parse_dnsx_jsonl(stdout: str) -> Dict[str, List[str]]:
    """Parse `dnsx -silent -a -resp -json` output into {host: [ip, ...]}."""
    resolved: Dict[str, List[str]] = {}
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "").strip().lower().rstrip(".")
        if not host or not DOMAIN_RE.match(host):
            continue
        ips = resolved.setdefault(host, [])
        raw_a = item.get("a") or []
        if isinstance(raw_a, str):
            raw_a = [raw_a]
        for candidate in raw_a:
            ip = str(candidate).strip()
            if _is_valid_ip(ip) and ip not in ips:
                ips.append(ip)
    return resolved


def _is_iis_record(record: Dict[str, Any], raw_headers: Any = None) -> bool:
    """Return True if server, technologies, title, or headers mention IIS, ASP.NET, or Exchange."""
    parts: List[str] = [
        str(record.get("server") or ""),
        str(record.get("title") or ""),
    ]
    techs = record.get("technologies") or []
    if isinstance(techs, list):
        parts.extend(str(t) for t in techs)
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            parts.append(f"{k}: {v}")
    elif isinstance(raw_headers, list):
        parts.extend(str(h) for h in raw_headers)
    elif isinstance(raw_headers, str):
        parts.append(raw_headers)
    haystack = "\n".join(parts)
    return bool(IIS_INDICATOR_RE.search(haystack))


def _parse_pd_httpx_jsonl(
    stdout: str,
    dns_map: Optional[Dict[str, List[str]]] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse `/usr/local/bin/pd-httpx -silent -json ...` JSONL output.

    Returns (host_records, iis_hostnames).
    """
    records: List[Dict[str, Any]] = []
    iis_hosts: List[str] = []
    iis_seen = set()

    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        if not isinstance(item, dict):
            continue

        url = str(item.get("url") or "").strip()
        raw_input = str(item.get("input") or "").strip().lower().rstrip(".")
        raw_host = str(item.get("host") or "").strip().lower().rstrip(".")
        if raw_input and "://" in raw_input:
            raw_input = (urlparse(raw_input).hostname or "").strip().lower().rstrip(".")
        if raw_host and "://" in raw_host:
            raw_host = (urlparse(raw_host).hostname or "").strip().lower().rstrip(".")
        if raw_host and not _is_valid_ip(raw_host):
            host = raw_host
        elif raw_input and not _is_valid_ip(raw_input):
            host = raw_input
        else:
            host = raw_host or raw_input
        if not host and url:
            host = (urlparse(url).hostname or "").strip().lower().rstrip(".")
        if not host:
            continue

        ip = str(item.get("host_ip") or "").strip()
        if not ip:
            raw_a = item.get("a") or []
            if isinstance(raw_a, list) and raw_a:
                ip = str(raw_a[0]).strip()
        if not ip and dns_map and dns_map.get(host):
            ip = dns_map[host][0]

        status_raw = item.get("status_code")
        status_code: Optional[int]
        try:
            status_code = int(status_raw) if status_raw is not None else None
        except (TypeError, ValueError):
            status_code = None

        raw_tech = item.get("tech") if item.get("tech") is not None else item.get("technologies")
        technologies: List[str] = []
        if isinstance(raw_tech, list):
            for t in raw_tech:
                ts = str(t).strip()
                if ts and ts not in technologies:
                    technologies.append(ts)

        record: Dict[str, Any] = {
            "host": host,
            "url": url,
            "ip": ip,
            "status_code": status_code,
            "server": str(item.get("webserver") or item.get("server") or "").strip(),
            "title": str(item.get("title") or "").strip(),
            "technologies": technologies,
            "open_ports": [],
        }
        records.append(record)

        raw_headers = item.get("header") if item.get("header") is not None else item.get("headers")
        if _is_iis_record(record, raw_headers=raw_headers) and host not in iis_seen:
            iis_seen.add(host)
            iis_hosts.append(host)

    return records, iis_hosts


def _parse_naabu_jsonl(stdout: str) -> Dict[str, List[int]]:
    """Parse `naabu -silent -top-ports 100 -json` output into {ip_or_host: [port, ...]}."""
    ports_map: Dict[str, List[int]] = {}
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        if not isinstance(item, dict):
            continue
        port_raw = item.get("port")
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            continue
        if not (1 <= port <= 65535):
            continue
        for key_field in ("ip", "host"):
            key = str(item.get(key_field) or "").strip().lower().rstrip(".")
            if key:
                plist = ports_map.setdefault(key, [])
                if port not in plist:
                    plist.append(port)
    for plist in ports_map.values():
        plist.sort()
    return ports_map


def _run_subfinder(domain: str, max_hosts: int, timeout: int) -> List[str]:
    argv = [SUBFINDER_BIN, "-silent", "-d", domain, "-timeout", "20"]
    proc = subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    hosts: List[str] = [domain]
    seen = {domain}
    for line in (proc.stdout or "").splitlines():
        h = line.strip().lower().rstrip(".")
        if h and DOMAIN_RE.match(h) and h not in seen:
            seen.add(h)
            hosts.append(h)
            if len(hosts) >= max_hosts:
                break
    return hosts


def _run_dnsx(hosts: List[str], timeout: int) -> Dict[str, List[str]]:
    argv = [DNSX_BIN, "-silent", "-a", "-resp", "-json"]
    proc = subprocess.run(
        argv,
        input="\n".join(hosts) + "\n",
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return _parse_dnsx_jsonl(proc.stdout or "")


def _run_pd_httpx(
    hosts: List[str],
    timeout: int,
    dns_map: Optional[Dict[str, List[str]]] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    argv = [
        PD_HTTPX_BIN,
        "-silent",
        "-json",
        "-title",
        "-tech-detect",
        "-server",
        "-status-code",
        "-follow-redirects",
        "-timeout",
        "8",
        "-threads",
        "30",
    ]
    proc = subprocess.run(
        argv,
        input="\n".join(hosts) + "\n",
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return _parse_pd_httpx_jsonl(proc.stdout or "", dns_map=dns_map)


def _run_naabu(ips: List[str], timeout: int) -> Dict[str, List[int]]:
    capped_ips = ips[:MAX_NAABU_IPS]
    argv = [NAABU_BIN, "-silent", "-top-ports", "100", "-json"]
    proc = subprocess.run(
        argv,
        input="\n".join(capped_ips) + "\n",
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return _parse_naabu_jsonl(proc.stdout or "")


def run_recon_sweep(
    target: str,
    *,
    skip_subfinder: bool = False,
    include_ports: bool = False,
    max_hosts: int = DEFAULT_MAX_HOSTS,
    timeout: int = DEFAULT_RECON_TIMEOUT,
) -> Dict[str, Any]:
    """Run the zero-LLM deterministic recon pipeline: subfinder -> dnsx -> pd-httpx (-> naabu)."""
    cap = _clamp_int(max_hosts, DEFAULT_MAX_HOSTS, 1, MAX_ALLOWED_HOSTS)
    total_timeout = _clamp_int(timeout, DEFAULT_RECON_TIMEOUT, MIN_RECON_TIMEOUT, MAX_RECON_TIMEOUT)
    hosts, is_single_root = parse_and_validate_targets(target, max_hosts=cap)

    deadline = time.monotonic() + total_timeout
    warnings: List[str] = []

    if is_single_root and not skip_subfinder:
        sf_timeout = min(30, _remaining_timeout(deadline, total_timeout))
        try:
            hosts = _run_subfinder(hosts[0], max_hosts=cap, timeout=sf_timeout)
        except subprocess.TimeoutExpired:
            warnings.append(f"subfinder timed out after {sf_timeout}s; continuing with root domain.")

    dns_map = _run_dnsx(hosts, timeout=_remaining_timeout(deadline, total_timeout))
    live_hosts = [h for h in hosts if h in dns_map]

    records: List[Dict[str, Any]] = []
    iis_hosts: List[str] = []
    if live_hosts:
        records, iis_hosts = _run_pd_httpx(
            live_hosts,
            timeout=_remaining_timeout(deadline, total_timeout),
            dns_map=dns_map,
        )

    if include_ports and dns_map:
        unique_ips: List[str] = []
        ip_seen = set()
        for ip_list in dns_map.values():
            for ip in ip_list:
                if ip not in ip_seen:
                    ip_seen.add(ip)
                    unique_ips.append(ip)
        if unique_ips:
            ports_map = _run_naabu(unique_ips, timeout=_remaining_timeout(deadline, total_timeout))
            for rec in records:
                ports = set(ports_map.get(rec["ip"], [])) | set(ports_map.get(rec["host"], []))
                rec["open_ports"] = sorted(ports)

    return {
        "ok": True,
        "tool": "recon_sweep",
        "summary": {
            "total_hosts": len(hosts),
            "resolved_hosts": len(live_hosts),
            "live_http_hosts": len(records),
            "iis_hosts_count": len(iis_hosts),
        },
        "iis_hosts": iis_hosts,
        "hosts": records,
        "warnings": warnings,
    }


def _available_tools() -> Dict[str, bool]:
    return {t: bool(shutil.which(t)) for t in sorted(ALLOWED_TOOLS)}


def _available_recon_binaries() -> Dict[str, bool]:
    return {
        "subfinder": bool(shutil.which(SUBFINDER_BIN)),
        "dnsx": bool(shutil.which(DNSX_BIN)),
        "pd-httpx": os.path.isfile(PD_HTTPX_BIN) and os.access(PD_HTTPX_BIN, os.X_OK),
        "naabu": bool(shutil.which(NAABU_BIN)),
    }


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
            self._send_json(200, {"ok": True, "tools": _available_tools(), "recon_binaries": _available_recon_binaries()})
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
                    "recon_binaries": _available_recon_binaries(),
                    "endpoints": ["/health", "/tools", "/run", "/recon_sweep"],
                    "custom_bin": custom,
                },
            )
            return
        self._send_json(404, {"error": "Not found"})

    def _read_json_body(self, max_bytes: int = MAX_BODY_BYTES) -> Optional[Dict[str, Any]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return None
        if length <= 0 or length > max_bytes:
            self._send_json(400, {"error": "Request body empty or too large"})
            return None
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "Invalid JSON body"})
            return None
        if not isinstance(body, dict):
            self._send_json(400, {"error": "JSON body must be an object"})
            return None
        return body

    def _handle_recon_sweep(self, body: Dict[str, Any]) -> None:
        raw_target = body.get("target")
        if raw_target is None:
            raw_target = body.get("targets") or body.get("hosts")
        if isinstance(raw_target, list):
            raw_target = "\n".join(str(x) for x in raw_target)
        target = str(raw_target or "")
        skip_subfinder = bool(body.get("skip_subfinder", False))
        include_ports = bool(body.get("include_ports", False))
        max_hosts = _clamp_int(body.get("max_hosts"), DEFAULT_MAX_HOSTS, 1, MAX_ALLOWED_HOSTS)
        timeout = _clamp_int(body.get("timeout"), DEFAULT_RECON_TIMEOUT, MIN_RECON_TIMEOUT, MAX_RECON_TIMEOUT)
        try:
            res = run_recon_sweep(
                target,
                skip_subfinder=skip_subfinder,
                include_ports=include_ports,
                max_hosts=max_hosts,
                timeout=timeout,
            )
            self._send_json(200, res)
        except ValueError as e:
            self._send_json(400, {"error": str(e)})
        except subprocess.TimeoutExpired:
            self._send_json(504, {"error": "recon_sweep timed out"})
        except Exception as e:
            self._send_json(500, {"error": str(e)})

    def do_POST(self) -> None:
        if self.path == "/recon_sweep":
            if not self._check_auth():
                return
            body = self._read_json_body(max_bytes=MAX_RECON_BODY_BYTES)
            if body is None:
                return
            self._handle_recon_sweep(body)
            return

        if self.path != "/run":
            self._send_json(404, {"error": "Not found"})
            return
        if not self._check_auth():
            return
        body = self._read_json_body(max_bytes=MAX_BODY_BYTES)
        if body is None:
            return

        tool = str(body.get("tool") or "")
        if tool.strip().lower() == "recon_sweep":
            self._handle_recon_sweep(body)
            return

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
