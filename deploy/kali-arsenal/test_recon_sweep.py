"""Unit tests for the kali-arsenal zero-LLM Recon Runner (item 107)."""

import importlib.util
import json
import pathlib
import subprocess
from unittest.mock import patch

import pytest

BRIDGE_PATH = pathlib.Path(__file__).resolve().parent / "bridge.py"


def _load_bridge():
    spec = importlib.util.spec_from_file_location("kali_bridge_recon", BRIDGE_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_parse_and_validate_targets_valid() -> None:
    bridge = _load_bridge()

    hosts, is_single = bridge.parse_and_validate_targets("Example.COM.")
    assert hosts == ["example.com"]
    assert is_single is True

    hosts_multi, is_single_multi = bridge.parse_and_validate_targets(
        "api.example.com, www.example.com\napi.example.com\nmail.example.com"
    )
    assert hosts_multi == ["api.example.com", "www.example.com", "mail.example.com"]
    assert is_single_multi is False

    hosts_capped, is_single_capped = bridge.parse_and_validate_targets(
        "a.example.com,b.example.com,c.example.com", max_hosts=2
    )
    assert hosts_capped == ["a.example.com", "b.example.com"]
    assert is_single_capped is False


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   \n,  ",
        "example.com; rm -rf /",
        "example.com && cat /etc/passwd",
        "$(whoami).example.com",
        "https://example.com",
        "-d example.com",
        "not a domain",
        "localhost",
    ],
)
def test_parse_and_validate_targets_rejects_invalid(bad_target: str) -> None:
    bridge = _load_bridge()
    with pytest.raises(ValueError):
        bridge.parse_and_validate_targets(bad_target)


def test_parse_pd_httpx_jsonl_and_iis_flagging() -> None:
    bridge = _load_bridge()
    jsonl = "\n".join(
        [
            json.dumps(
                {
                    "input": "mail.acme.com",
                    "url": "https://mail.acme.com",
                    "host": "93.184.216.10",
                    "host_ip": "93.184.216.10",
                    "status_code": 200,
                    "webserver": "Microsoft-IIS/10.0",
                    "title": "Outlook Web App",
                    "tech": ["IIS:10.0", "ASP.NET", "Microsoft-IIS/10.0"],
                }
            ),
            json.dumps(
                {
                    "input": "portal.acme.com",
                    "url": "https://portal.acme.com",
                    "status_code": 302,
                    "webserver": "nginx/1.25.0",
                    "title": "Portal",
                    "tech": ["Nginx"],
                    "header": {"x_powered_by": "ASP.NET", "server": "nginx"},
                }
            ),
            json.dumps(
                {
                    "input": "www.acme.com",
                    "url": "https://www.acme.com",
                    "status_code": 200,
                    "webserver": "cloudflare",
                    "title": "Acme Home",
                    "tech": ["Cloudflare", "React"],
                }
            ),
            "{not-json",
            "",
        ]
    )
    dns_map = {
        "mail.acme.com": ["93.184.216.10"],
        "portal.acme.com": ["93.184.216.11"],
        "www.acme.com": ["93.184.216.12"],
    }
    records, iis_hosts = bridge._parse_pd_httpx_jsonl(jsonl, dns_map=dns_map)
    assert len(records) == 3

    assert records[0]["host"] == "mail.acme.com"
    assert records[0]["ip"] == "93.184.216.10"
    assert records[0]["status_code"] == 200
    assert records[0]["server"] == "Microsoft-IIS/10.0"
    assert records[0]["title"] == "Outlook Web App"
    assert records[0]["technologies"] == ["IIS:10.0", "ASP.NET", "Microsoft-IIS/10.0"]
    assert records[0]["open_ports"] == []

    assert records[1]["host"] == "portal.acme.com"
    assert records[1]["ip"] == "93.184.216.11"
    assert records[1]["server"] == "nginx/1.25.0"
    assert records[2]["host"] == "www.acme.com"
    assert records[2]["ip"] == "93.184.216.12"
    assert records[2]["server"] == "cloudflare"
    assert iis_hosts == ["mail.acme.com", "portal.acme.com"]


def test_is_iis_record_variants() -> None:
    bridge = _load_bridge()
    assert bridge._is_iis_record({"server": "Microsoft-IIS/8.5"}) is True
    assert bridge._is_iis_record({"technologies": ["ASP.NET"]}) is True
    assert bridge._is_iis_record({"title": "Microsoft Exchange Server"}) is True
    assert bridge._is_iis_record({"server": "nginx"}, raw_headers={"X-AspNet-Version": "4.0.30319"}) is True
    assert bridge._is_iis_record({"server": "Apache/2.4", "title": "Docs", "technologies": ["PHP"]}) is False


def test_recon_sweep_orchestration_mocked() -> None:
    bridge = _load_bridge()
    calls = []

    def fake_run(argv, **kwargs):
        assert kwargs.get("shell") is False
        calls.append((argv, kwargs.get("input")))
        if argv[0] == "subfinder":
            return subprocess.CompletedProcess(
                argv, 0, stdout="mail.acme.com\nwww.acme.com\nmail.acme.com\nbad;inject\n", stderr=""
            )
        if argv[0] == "dnsx":
            return subprocess.CompletedProcess(
                argv,
                0,
                stdout="\n".join(
                    [
                        json.dumps({"host": "acme.com", "a": ["10.0.0.1"]}),
                        json.dumps({"host": "mail.acme.com", "a": ["10.0.0.2"]}),
                        json.dumps({"host": "www.acme.com", "a": ["10.0.0.3"]}),
                    ]
                ),
                stderr="",
            )
        if argv[0] == "/usr/local/bin/pd-httpx":
            return subprocess.CompletedProcess(
                argv,
                0,
                stdout="\n".join(
                    [
                        json.dumps(
                            {
                                "input": "mail.acme.com",
                                "url": "https://mail.acme.com",
                                "host": "mail.acme.com",
                                "host_ip": "10.0.0.2",
                                "status_code": 200,
                                "webserver": "Microsoft-IIS/10.0",
                                "title": "Exchange Login",
                                "tech": ["IIS:10.0", "ASP.NET"],
                            }
                        ),
                        json.dumps(
                            {
                                "input": "www.acme.com",
                                "url": "https://www.acme.com",
                                "host": "www.acme.com",
                                "host_ip": "10.0.0.3",
                                "status_code": 200,
                                "webserver": "nginx",
                                "title": "Acme",
                                "tech": ["Nginx"],
                            }
                        ),
                    ]
                ),
                stderr="",
            )
        if argv[0] == "naabu":
            return subprocess.CompletedProcess(
                argv,
                0,
                stdout="\n".join(
                    [
                        json.dumps({"ip": "10.0.0.2", "port": 443}),
                        json.dumps({"ip": "10.0.0.2", "port": 80}),
                        json.dumps({"ip": "10.0.0.3", "port": 443}),
                    ]
                ),
                stderr="",
            )
        raise AssertionError(f"Unexpected argv: {argv}")

    with patch.object(bridge.subprocess, "run", side_effect=fake_run):
        res = bridge.run_recon_sweep("acme.com", include_ports=True, max_hosts=50, timeout=60)

    assert res["ok"] is True
    assert res["tool"] == "recon_sweep"
    assert res["summary"] == {
        "total_hosts": 3,
        "resolved_hosts": 3,
        "live_http_hosts": 2,
        "iis_hosts_count": 1,
    }
    assert res["iis_hosts"] == ["mail.acme.com"]
    assert len(res["hosts"]) == 2
    by_host = {h["host"]: h for h in res["hosts"]}
    assert by_host["mail.acme.com"]["open_ports"] == [80, 443]
    assert by_host["www.acme.com"]["open_ports"] == [443]
    assert [c[0][0] for c in calls] == ["subfinder", "dnsx", "/usr/local/bin/pd-httpx", "naabu"]


def test_recon_sweep_skip_subfinder_and_no_ports() -> None:
    bridge = _load_bridge()
    called_bins = []

    def fake_run(argv, **kwargs):
        called_bins.append(argv[0])
        if argv[0] == "dnsx":
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"host": "app.acme.com", "a": ["10.0.0.5"]}), stderr=""
            )
        if argv[0] == "/usr/local/bin/pd-httpx":
            return subprocess.CompletedProcess(
                argv,
                0,
                stdout=json.dumps(
                    {
                        "input": "app.acme.com",
                        "url": "https://app.acme.com",
                        "host": "app.acme.com",
                        "host_ip": "10.0.0.5",
                        "status_code": 200,
                        "webserver": "caddy",
                        "title": "App",
                        "tech": ["Caddy"],
                    }
                ),
                stderr="",
            )
        raise AssertionError(f"Unexpected argv: {argv}")

    with patch.object(bridge.subprocess, "run", side_effect=fake_run):
        res = bridge.run_recon_sweep("app.acme.com", skip_subfinder=True, include_ports=False)

    assert called_bins == ["dnsx", "/usr/local/bin/pd-httpx"]
    assert res["summary"]["total_hosts"] == 1
    assert res["summary"]["live_http_hosts"] == 1
    assert res["summary"]["iis_hosts_count"] == 0
    assert res["iis_hosts"] == []
    assert res["hosts"][0]["open_ports"] == []
