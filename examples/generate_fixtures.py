from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, DNSRR, TCP, UDP, Dot1Q, Ether, IPv6, wrpcap, wrpcapng

ROOT = Path(__file__).parent
BASE_TS = datetime(2026, 12, 12, 10, 0, 0, tzinfo=UTC)


def iso(offset_seconds: float) -> str:
    return (BASE_TS + timedelta(seconds=offset_seconds)).isoformat()


def make_eve() -> None:
    lines: list[str] = []
    seq = 1000

    def add(payload: dict) -> None:
        lines.append(json.dumps(payload, ensure_ascii=False))

    for i in range(4):
        seq += 1
        add(
            {
                "timestamp": iso(i * 5),
                "event_type": "dns",
                "flow_id": seq,
                "community_id": f"demo-benign-dns-{i}",
                "src_ip": "192.168.8.11",
                "src_port": 53000 + i,
                "dest_ip": "8.8.8.8",
                "dest_port": 53,
                "proto": "UDP",
                "dns": {"type": "query", "id": 100 + i, "rrname": "example.com.", "rrtype": "A"},
            }
        )

    for i in range(12):
        seq += 1
        add(
            {
                "timestamp": iso(30 + i * 10),
                "event_type": "alert",
                "flow_id": seq,
                "community_id": f"demo-c2-{i}",
                "src_ip": "192.168.8.11",
                "src_port": 51000 + i,
                "dest_ip": "203.0.113.10",
                "dest_port": 443,
                "proto": "TCP",
                "alert": {
                    "signature_id": 9000001,
                    "signature": "DEMO C2 Beacon to documentation IP",
                    "severity": 1,
                    "category": "Command and Control",
                },
            }
        )
        if i < 3:
            add(
                {
                    "timestamp": iso(31 + i * 10),
                    "event_type": "tls",
                    "flow_id": seq,
                    "community_id": f"demo-c2-{i}",
                    "src_ip": "192.168.8.11",
                    "dest_ip": "203.0.113.10",
                    "dest_port": 443,
                    "proto": "TCP",
                    "tls": {
                        "sni": "update-sync.example.com",
                        "subject": "CN=demo",
                        "issuerdn": "CN=DemoCA",
                    },
                }
            )

    add(
        {
            "timestamp": iso(160),
            "event_type": "fileinfo",
            "flow_id": 1001,
            "community_id": "demo-c2-0",
            "src_ip": "203.0.113.10",
            "dest_ip": "192.168.8.11",
            "proto": "TCP",
            "fileinfo": {
                "filename": "demo_update.bin",
                "md5": "d41d8cd98f00b204e9800998ecf8427e",
                "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
        }
    )

    for i in range(8):
        seq += 1
        add(
            {
                "timestamp": iso(180 + i * 15),
                "event_type": "alert",
                "flow_id": seq,
                "community_id": f"demo-linux-{i}",
                "src_ip": "192.168.8.12",
                "src_port": 40000 + i,
                "dest_ip": "198.51.100.20",
                "dest_port": 8443,
                "proto": "TCP",
                "alert": {
                    "signature_id": 9000002,
                    "signature": "DEMO Suspicious outbound TLS to Linux IOC",
                    "severity": 1,
                    "category": "Potentially Bad Traffic",
                },
            }
        )

    for i in range(5):
        seq += 1
        add(
            {
                "timestamp": iso(300 + i * 12),
                "event_type": "alert",
                "flow_id": seq,
                "community_id": f"demo-med-{i}",
                "src_ip": "192.168.8.11",
                "src_port": 52000 + i,
                "dest_ip": "198.51.100.44",
                "dest_port": 80,
                "proto": "TCP",
                "alert": {
                    "signature_id": 9000003,
                    "signature": "DEMO Medium severity HTTP probe",
                    "severity": 2,
                    "category": "Web Application Attack",
                },
            }
        )

    for i in range(35):
        seq += 1
        add(
            {
                "timestamp": iso(400 + i * 0.5),
                "event_type": "dns",
                "flow_id": seq,
                "community_id": f"demo-dns-spike-{i}",
                "src_ip": "192.168.8.11",
                "src_port": 53000,
                "dest_ip": "192.168.10.10",
                "dest_port": 53,
                "proto": "UDP",
                "dns": {
                    "type": "query",
                    "id": 5000 + i,
                    "rrname": "update-sync.example.com.",
                    "rrtype": "A",
                },
            }
        )
        if i < 2:
            add(
                {
                    "timestamp": iso(400.1 + i * 0.5),
                    "event_type": "dns",
                    "flow_id": seq,
                    "community_id": f"demo-dns-spike-{i}-dup",
                    "src_ip": "192.168.8.11",
                    "src_port": 53000,
                    "dest_ip": "192.168.10.10",
                    "dest_port": 53,
                    "proto": "UDP",
                    "dns": {
                        "type": "query",
                        "id": 5000 + i,
                        "rrname": "update-sync.example.com.",
                        "rrtype": "A",
                    },
                }
            )
        if i < 3:
            add(
                {
                    "timestamp": iso(400.4 + i * 0.5),
                    "event_type": "dns",
                    "flow_id": seq,
                    "community_id": f"demo-dns-ans-{i}",
                    "src_ip": "192.168.10.10",
                    "src_port": 53,
                    "dest_ip": "192.168.8.11",
                    "dest_port": 53000,
                    "proto": "UDP",
                    "dns": {
                        "type": "answer",
                        "id": 5000 + i,
                        "rrname": "update-sync.example.com.",
                        "rrtype": "A",
                    },
                }
            )

    seq += 1
    add(
        {
            "timestamp": iso(500),
            "event_type": "flow",
            "flow_id": seq,
            "community_id": "demo-ssh-lateral",
            "src_ip": "192.168.8.11",
            "src_port": 52222,
            "dest_ip": "192.168.8.12",
            "dest_port": 22,
            "proto": "TCP",
            "flow": {
                "pkts_toserver": 12,
                "pkts_toclient": 10,
                "bytes_toserver": 2400,
                "bytes_toclient": 1800,
            },
        }
    )
    seq += 1
    add(
        {
            "timestamp": iso(540),
            "event_type": "flow",
            "flow_id": seq,
            "community_id": "demo-smb-dc",
            "src_ip": "192.168.8.11",
            "src_port": 53444,
            "dest_ip": "192.168.10.10",
            "dest_port": 445,
            "proto": "TCP",
            "flow": {
                "pkts_toserver": 20,
                "pkts_toclient": 18,
                "bytes_toserver": 8000,
                "bytes_toclient": 6000,
            },
        }
    )

    lines.append("{this is broken json, must be skipped with line number}")
    (ROOT / "eve.json").write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_pcaps() -> None:
    t0 = BASE_TS.timestamp()
    mac_ws = "02:00:00:00:08:11"
    mac_srv = "02:00:00:00:08:12"
    pkts = [
        Ether(src=mac_ws, dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc=mac_ws, psrc="192.168.8.11", pdst="192.168.8.12"),
        Ether(src=mac_srv, dst=mac_ws)
        / ARP(op=2, hwsrc=mac_srv, hwdst=mac_ws, psrc="192.168.8.12", pdst="192.168.8.11"),
        Ether(src=mac_ws, dst=mac_srv)
        / Dot1Q(vlan=8)
        / IPv6(src="2001:db8::11", dst="2001:db8::12")
        / TCP(sport=51000, dport=443, flags="S"),
        Ether(src=mac_ws, dst="02:00:00:00:10:10")
        / IPv6(src="2001:db8::11", dst="2001:db8::53")
        / UDP(sport=53000, dport=53)
        / DNS(id=5001, rd=1, qd=DNSQR(qname="update-sync.example.com.")),
        Ether(src="02:00:00:00:10:10", dst=mac_ws)
        / IPv6(src="2001:db8::53", dst="2001:db8::11")
        / UDP(sport=53, dport=53000)
        / DNS(
            id=5001,
            qr=1,
            qd=DNSQR(qname="update-sync.example.com."),
            an=DNSRR(rrname="update-sync.example.com.", rdata="203.0.113.10"),
        ),
        Ether(src=mac_ws, dst=mac_srv)
        / IPv6(src="2001:db8::11", dst="2001:db8::12")
        / TCP(sport=52222, dport=22, flags="S"),
        Ether(src=mac_ws, dst=mac_srv)
        / IPv6(src="2001:db8::11", dst="2001:db8::12")
        / TCP(sport=52222, dport=22, flags="SA"),
        Ether(src=mac_ws, dst="02:00:00:00:10:10")
        / IPv6(src="2001:db8::11", dst="2001:db8::10")
        / TCP(sport=53444, dport=445, flags="PA"),
    ]
    from scapy.all import IP

    pkts_v4 = [
        Ether(src=mac_ws, dst="02:00:00:00:00:01")
        / IP(src="192.168.8.11", dst="203.0.113.10")
        / TCP(sport=51000, dport=443, flags="S"),
        Ether(src=mac_ws, dst="02:00:00:00:10:10")
        / IP(src="192.168.8.11", dst="192.168.10.10")
        / UDP(sport=53000, dport=53)
        / DNS(id=5001, rd=1, qd=DNSQR(qname="update-sync.example.com.")),
    ]
    all_pkts = []
    for idx, pkt in enumerate(pkts_v4 + pkts):
        pkt.time = t0 + idx * 2.5
        all_pkts.append(pkt)
    wrpcap(str(ROOT / "capture.pcap"), all_pkts)
    wrpcapng(str(ROOT / "capture.pcapng"), all_pkts)


def make_zeek() -> None:
    zdir = ROOT / "zeek"
    zdir.mkdir(exist_ok=True)
    (zdir / "conn.log").write_text(
        json.dumps(
            {
                "ts": BASE_TS.timestamp() + 500,
                "uid": "CDemoSSH0001",
                "id.orig_h": "192.168.8.11",
                "id.orig_p": 52222,
                "id.resp_h": "192.168.8.12",
                "id.resp_p": 22,
                "proto": "tcp",
                "community_id": "demo-ssh-lateral",
                "orig_bytes": 2400,
                "resp_bytes": 1800,
                "conn_state": "SF",
                "duration": 4.2,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (zdir / "dns.log").write_text(
        json.dumps(
            {
                "ts": BASE_TS.timestamp() + 400,
                "uid": "CDemoDNS0001",
                "id.orig_h": "192.168.8.11",
                "id.orig_p": 53000,
                "id.resp_h": "192.168.10.10",
                "id.resp_p": 53,
                "proto": "udp",
                "query": "update-sync.example.com",
                "qtype_name": "A",
                "trans_id": 5000,
                "answers": ["203.0.113.10"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (zdir / "http.log").write_text(
        json.dumps(
            {
                "ts": BASE_TS.timestamp() + 305,
                "uid": "CDemoHTTP001",
                "id.orig_h": "192.168.8.11",
                "id.resp_h": "198.51.100.44",
                "id.resp_p": 80,
                "host": "198.51.100.44",
                "uri": "/demo/probe?id=1",
                "method": "GET",
                "status_code": 200,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (zdir / "ssl.log").write_text(
        json.dumps(
            {
                "ts": BASE_TS.timestamp() + 31,
                "uid": "CDemoTLS0001",
                "id.orig_h": "192.168.8.11",
                "id.resp_h": "203.0.113.10",
                "id.resp_p": 443,
                "server_name": "update-sync.example.com",
                "subject": "CN=demo",
                "issuer": "CN=DemoCA",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (zdir / "files.log").write_text(
        json.dumps(
            {
                "ts": BASE_TS.timestamp() + 160,
                "uid": "CDemoFile001",
                "id.orig_h": "203.0.113.10",
                "id.resp_h": "192.168.8.11",
                "filename": "demo_update.bin",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "mime_type": "application/octet-stream",
            }
        )
        + "\n",
        encoding="utf-8",
    )


def make_configs() -> None:
    inventory = {
        "hosts": [
            {
                "host_id": "host:192.168.8.11",
                "ip": "192.168.8.11",
                "mac": "02:00:00:00:08:11",
                "hostname": "WS-01",
                "role": "workstation",
                "os": "Windows 11",
                "zone": "192.168.8.0/24",
                "vlan": 8,
            },
            {
                "host_id": "host:192.168.8.12",
                "ip": "192.168.8.12",
                "mac": "02:00:00:00:08:12",
                "hostname": "linux-01",
                "role": "server",
                "os": "Linux",
                "zone": "192.168.8.0/24",
                "vlan": 8,
            },
            {
                "host_id": "host:192.168.10.10",
                "ip": "192.168.10.10",
                "hostname": "dc-01",
                "roles": ["identity", "dns", "file_server"],
                "os": "Windows Server 2019",
                "zone": "192.168.10.0/24",
                "vlan": 10,
            },
        ],
        "links": [
            {
                "src": "host:192.168.8.11",
                "dst": "host:192.168.10.10",
                "type": "physical",
                "source": "inventory",
            }
        ],
    }
    (ROOT / "inventory.json").write_text(
        json.dumps(inventory, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    profile = {
        "schema_version": 1,
        "operating_systems": ["Windows 10/11", "Windows Server", "Linux"],
        "identity": ["AD (2019)"],
        "network_services": ["DNS", "Firewall", "Suricata"],
        "telemetry": ["Sysmon", "auditd", "journald", "Suricata"],
        "siem": ["Splunk", "Elastic/OpenSearch"],
        "mail_gateway": True,
        "retention_days": {"sysmon": 30, "firewall": 90},
        "internal_cidrs": ["192.168.8.0/24", "192.168.10.0/24", "192.168.20.0/24"],
        "internal_domains": ["corp.example.internal"],
        "local_location": {
            "city": "Demo Local Zone (synthetic)",
            "latitude": 55.75,
            "longitude": 37.61,
        },
        "timezone": "UTC",
        "node_roles": {},
    }
    (ROOT / "profile.json").write_text(
        json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    (ROOT / "approved_iocs.txt").write_text(
        "# DEMO allowlist: documentation ranges, никогда не передаются в реальную сеть\n"
        "203.0.113.0/24\n198.51.100.0/24\nupdate-sync.example.com\n",
        encoding="utf-8",
    )
    (ROOT / "ioc.txt").write_text(
        "# Ручной IOC без локального наблюдения (insufficient в DEMO)\n192.0.2.50\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    make_eve()
    make_pcaps()
    make_zeek()
    make_configs()
    print("Synthetic fixtures generated in", ROOT)
