from __future__ import annotations

import http.client
import json
import threading
from pathlib import Path

from tmh.web.payload import prepare_payload
from tmh.web.server import TMHWebServer


def _upload(port: int, token: str, name: str, body: bytes) -> None:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(
        "POST",
        f"/api/upload?name={name}",
        body=body,
        headers={
            "Host": f"127.0.0.1:{port}",
            "X-TMH-Token": token,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    assert conn.getresponse().status == 200
    conn.close()


def _request(
    port: int, token: str, method: str, path: str, body: bytes | None = None
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {
        "Host": f"127.0.0.1:{port}",
        "X-TMH-Token": token,
        "X-Requested-With": "XMLHttpRequest",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    result = (resp.status, dict(resp.getheaders()), resp.read())
    conn.close()
    return result


def test_api_validate_accepts_ioc_file_and_blocks_invalid_live(tmp_path: Path) -> None:
    token = "validation-token-1234567890"
    server = TMHWebServer(("127.0.0.1", 0), token=token, workdir=tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = int(server.server_address[1])
    try:
        _upload(port, token, "sample_ioc.txt", b"8.8.8.8\n")
        _upload(
            port,
            token,
            "sample_eve.json",
            b'{"event_type":"flow","src_ip":"1.2.3.4","dst_ip":"5.6.7.8"}\n',
        )

        status, _, body = _request(
            port,
            token,
            "POST",
            "/api/validate",
            json.dumps(
                {"mode": "offline", "files": ["sample_ioc.txt"], "file_kind": "auto"}
            ).encode(),
        )
        assert status == 200, body
        assert json.loads(body)["ok"] is True

        status, _, body = _request(
            port,
            token,
            "POST",
            "/api/validate",
            json.dumps(
                {"mode": "live", "files": ["sample_ioc.txt"], "file_kind": "auto", "allowlist": ""}
            ).encode(),
        )
        assert status == 200, body
        assert json.loads(body)["ok"] is True

        status, _, body = _request(
            port,
            token,
            "POST",
            "/api/validate",
            json.dumps(
                {"mode": "live", "files": ["sample_eve.json"], "file_kind": "auto", "allowlist": ""}
            ).encode(),
        )
        assert status == 400
        assert "LIVE" in json.loads(body)["error"]

        status, _, body = _request(
            port,
            token,
            "POST",
            "/api/validate",
            json.dumps({"mode": "offline", "iocs": "/etc/passwd"}).encode(),
        )
        assert status == 400
        assert "нет ни одного корректного индикатора" in json.loads(body)["error"]
    finally:
        server.shutdown()
        server.server_close()


def test_prepare_payload_builds_file_kinds_and_authorization(tmp_path: Path) -> None:
    inp = tmp_path / "workspace" / "input"
    inp.mkdir(parents=True)
    (inp / "sample_ioc.txt").write_text("8.8.8.8\n", encoding="utf-8")
    (inp / "sample.pcap").write_bytes(b"dlt_pcap\n")
    (inp / "conn.log").write_text(
        '{"ts":1,"uid":"C1","id.orig_h":"1.2.3.4","id.resp_h":"5.6.7.8"}\n',
        encoding="utf-8",
    )

    ioc = prepare_payload(
        {"mode": "offline", "files": ["sample_ioc.txt"], "file_kind": "ioc"}, tmp_path
    )
    assert ioc.errors == []
    assert any("--ioc-file" in arg for arg in ioc.argv)

    pcap = prepare_payload(
        {"mode": "offline", "files": ["sample.pcap"], "file_kind": "pcap"}, tmp_path
    )
    assert pcap.errors == []
    assert any("--pcap" in arg for arg in pcap.argv)

    zeek = prepare_payload(
        {"mode": "offline", "files": ["conn.log"], "file_kind": "zeek"}, tmp_path
    )
    assert zeek.errors == []
    assert any("--zeek-dir" in arg for arg in zeek.argv)

    auto_zeek = prepare_payload({"mode": "offline", "files": ["conn.log"]}, tmp_path)
    assert auto_zeek.errors == []
    assert any("--zeek-dir" in arg for arg in auto_zeek.argv)

    live_ioc = prepare_payload(
        {"mode": "live", "files": ["sample_ioc.txt"], "file_kind": "ioc", "allowlist": ""},
        tmp_path,
    )
    assert live_ioc.errors == []
    assert "--allow-manual-file" in live_ioc.argv

    eve = prepare_payload(
        {"mode": "live", "files": ["conn.log"], "file_kind": "eve", "allowlist": "8.8.8.8"},
        tmp_path,
    )
    assert eve.errors == []
    assert "--allowlist" in eve.argv


def test_prepare_payload_provider_selection(tmp_path: Path) -> None:
    live = prepare_payload(
        {
            "mode": "live",
            "iocs": "CVE-2026-3909",
            "providers": ["vulners", "virustotal", "vulners"],
        },
        tmp_path,
    )
    assert live.errors == []
    idx = live.argv.index("--providers")
    assert live.argv[idx + 1] == "vulners,virustotal"

    empty = prepare_payload(
        {"mode": "live", "iocs": "8.8.8.8", "providers": []},
        tmp_path,
    )
    assert any("хотя бы один TI-провайдер" in e for e in empty.errors)

    unknown = prepare_payload(
        {"mode": "live", "iocs": "8.8.8.8", "providers": ["unknown_api"]},
        tmp_path,
    )
    assert any("Неизвестные провайдеры" in e for e in unknown.errors)

    offline = prepare_payload({"mode": "offline", "iocs": "8.8.8.8"}, tmp_path)
    assert offline.errors == []
    assert "--providers" not in offline.argv
