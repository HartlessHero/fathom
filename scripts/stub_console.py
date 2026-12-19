"""A deterministic stand-in for the Weirvern OS API, used by fathom's tests and demos.

It serves the v2 wire shapes at /api/v1/... with RFC 5737 documentation addresses
only, and checks that a Bearer token is present (any token is accepted; the
fixture does not model roles). No state changes on disk; POST /api/v1/proposals
answers with a fixed pending proposal.

    python scripts/stub_console.py --port 0
    -> prints "stub console listening on http://127.0.0.1:<port>"

Run it from anywhere; the tests start it as a subprocess.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Fixed clock for deterministic output: 2026-12-19T00:00:00Z.
NOW_MS = 1_797_638_400_000
WS1 = NOW_MS - 600_000
WE1 = WS1 + 300_000
WS2 = NOW_MS - 3 * 3_600_000
WE2 = WS2 + 300_000

EP1 = {
    "id": "ep_0000000000a1",
    "host": "192.0.2.10",
    "window_start_ms": WS1,
    "window_end_ms": WE1,
    "detector": "corroborated",
    "model_id": "first_seen_egress.destination@v1,first_seen_egress.dns@v1,inbound_burst@v1",
    "severity": "high",
    "score": 12.0,
    "threshold": 10.0,
    "status": "open",
    "created_ms": NOW_MS + 1000,
    "updated_ms": NOW_MS + 5000,
    "evidence": {
        "corroborated": True,
        "contributing": ["first_seen_egress.destination", "first_seen_egress.dns", "inbound_burst"],
        "role": "server-inbound-only",
        "families": [
            {"detector": "first_seen_egress.destination", "model_id": "first_seen_egress.destination@v1",
             "score": 10.0, "threshold": 1.0, "anomalous": 1, "strong": True,
             "detail": "192.0.2.10 first-seen new destination: 203.0.113.9",
             "calibration": {"status": "deterministic", "n": 0, "far": None}},
            {"detector": "first_seen_egress.dns", "model_id": "first_seen_egress.dns@v1",
             "score": 10.0, "threshold": 1.0, "anomalous": 1, "strong": True,
             "detail": "192.0.2.10 first-seen new DNS name: beacon.example.com",
             "calibration": {"status": "deterministic", "n": 0, "far": None}},
            {"detector": "inbound_burst", "model_id": "inbound_burst@v1",
             "score": 12.0, "threshold": 10.0, "anomalous": 1, "strong": False,
             "detail": "198.51.100.66 opened 12 connections to 192.0.2.10 in 5 minutes (4 failed/reset)",
             "calibration": {"status": "deterministic", "n": 0, "far": None}},
        ],
        "calibration": {"status": "deterministic", "n": 0, "far": None},
        "exposure": [{"product": "nginx", "version": "1.30.2", "cve": "CVE-2026-123007", "cvss": 9.8,
                      "summary": "HTTP/2 heap overflow reachable by a dynamic exploit",
                      "fixed_note": "Upgrade to 1.31.9 (mainline) or 1.30.7 (stable)."}],
        "playbook": {"id": "server-compromise-egress",
                     "title": "Suspected server compromise: confirm, contain, patch",
                     "steps": ["Confirm the exposed service against the fixed releases (see any Exposure note) and patch first.",
                               "Check worker crash logs for the episode window.",
                               "Isolate the host if the outbound evidence is confirmed."]},
        "signatures": [{"sid": "2027865", "rev": "3",
                        "signature": "ET EXPLOIT Possible nginx HTTP/2 Heap Overflow",
                        "category": "A Network Trojan was detected", "severity": 1,
                        "alerts": 2, "last_ts_ms": WS1 + 20_000}],
        "analysis": None,
    },
}

EP2 = {
    "id": "ep_0000000000a2",
    "host": "192.0.2.11",
    "window_start_ms": WS2,
    "window_end_ms": WE2,
    "detector": "inbound_burst",
    "model_id": "inbound_burst@v1",
    "severity": "medium",
    "score": 11.0,
    "threshold": 10.0,
    "status": "acknowledged",
    "created_ms": NOW_MS - 3_500_000,
    "updated_ms": NOW_MS - 3_400_000,
    "evidence": {
        "corroborated": False,
        "contributing": ["inbound_burst"],
        "role": "server-inbound-only",
        "families": [
            {"detector": "inbound_burst", "model_id": "inbound_burst@v1",
             "score": 11.0, "threshold": 10.0, "anomalous": 1, "strong": False,
             "detail": "198.51.100.77 opened 11 connections to 192.0.2.11 in 5 minutes (2 failed/reset)",
             "calibration": {"status": "deterministic", "n": 0, "far": None}},
        ],
        "calibration": {"status": "deterministic", "n": 0, "far": None},
        "exposure": [],
        "playbook": {"id": "worker-crash-churn", "title": "Worker crash churn on an inbound-only server",
                     "steps": ["Compare the restart/exit count with the inbound connections from the same window."]},
        "signatures": [],
        "analysis": None,
    },
}

REVIEWS = {
    "ep_0000000000a1": [{"status": "acknowledged", "actor": "admin",
                         "reason": "investigating the nginx host", "ts_ms": NOW_MS + 60_000}],
    "ep_0000000000a2": [],
}

DETECTIONS = [
    {"window_start_ms": WS1, "window_end_ms": WE1, "host": "192.0.2.10",
     "detector": "first_seen_egress.destination", "model_id": "first_seen_egress.destination@v1",
     "score": 10.0, "threshold": 1.0, "anomalous": 1, "calibration_status": "deterministic",
     "calibration_n": 0, "calibration_far": None},
    {"window_start_ms": WS1, "window_end_ms": WE1, "host": "192.0.2.10",
     "detector": "first_seen_egress.dns", "model_id": "first_seen_egress.dns@v1",
     "score": 10.0, "threshold": 1.0, "anomalous": 1, "calibration_status": "deterministic",
     "calibration_n": 0, "calibration_far": None},
    {"window_start_ms": WS1, "window_end_ms": WE1, "host": "192.0.2.10",
     "detector": "inbound_burst", "model_id": "inbound_burst@v1",
     "score": 12.0, "threshold": 10.0, "anomalous": 1, "calibration_status": "deterministic",
     "calibration_n": 0, "calibration_far": None},
    {"window_start_ms": WS1, "window_end_ms": WE1, "host": "192.0.2.12",
     "detector": "adaptive_baseline", "model_id": "adaptive_baseline@v1",
     "score": 12.5, "threshold": 3.1, "anomalous": 1, "calibration_status": "calibrated",
     "calibration_n": 108, "calibration_far": 0.01},
    {"window_start_ms": WS1, "window_end_ms": WE1, "host": "192.0.2.13",
     "detector": "adaptive_baseline", "model_id": "adaptive_baseline@v1",
     "score": 4.0, "threshold": 6.0, "anomalous": 0, "calibration_status": "held",
     "calibration_n": 8, "calibration_far": None},
]

FLOWS = [
    {"ts_ms": WS1 + 50_000, "sensor_id": "sensor-a", "iface": "eth1", "flow_id": "C1",
     "src_addr": "198.51.100.66", "src_port": 51234, "dst_addr": "192.0.2.10", "dst_port": 443,
     "proto": "tcp", "app_proto": "tls", "bytes": 812, "packets": 9, "duration_ms": 120,
     "attrs": {"conn_state": "SF", "service": "ssl"}},
    {"ts_ms": WS1 + 51_000, "sensor_id": "sensor-a", "iface": "eth1", "flow_id": "C2",
     "src_addr": "198.51.100.66", "src_port": 51235, "dst_addr": "192.0.2.10", "dst_port": 443,
     "proto": "tcp", "app_proto": "tls", "bytes": None, "packets": 2, "duration_ms": 40,
     "attrs": {"conn_state": "S0", "service": "ssl"}},
    {"ts_ms": WS1 + 70_000, "sensor_id": "sensor-a", "iface": "eth1", "flow_id": "C3",
     "src_addr": "192.0.2.10", "src_port": 41000, "dst_addr": "203.0.113.9", "dst_port": 443,
     "proto": "tcp", "app_proto": "tls", "bytes": 5000, "packets": 12, "duration_ms": 300,
     "attrs": {"conn_state": "SF", "service": "ssl"}},
]

ZEEK = {
    "flow": FLOWS,
    "dns": [{"ts_ms": WS1 + 60_000, "sensor_id": "sensor-a", "iface": "eth1", "flow_id": "D1",
             "src_addr": "192.0.2.10", "src_port": 5353, "dst_addr": "192.0.2.1", "dst_port": 53,
             "proto": "udp", "app_proto": "dns", "bytes": None, "packets": None, "duration_ms": None,
             "attrs": {"query": "beacon.example.com", "qtype_name": "A", "rcode_name": "NOERROR"}}],
    "tls": [{"ts_ms": WS1 + 70_000, "sensor_id": "sensor-a", "iface": "eth1", "flow_id": "S1",
             "src_addr": "192.0.2.10", "src_port": 41000, "dst_addr": "203.0.113.9", "dst_port": 443,
             "proto": "tcp", "app_proto": "tls", "bytes": None, "packets": None, "duration_ms": None,
             "attrs": {"server_name": "beacon.example.com",
                       "ja4": "t13d1516h2_8daaf6152771_b186095e22b6", "version": "TLSv13"}}],
    "http": [{"ts_ms": WS1 + 65_000, "sensor_id": "sensor-a", "iface": "eth1", "flow_id": "H1",
              "src_addr": "192.0.2.10", "src_port": 50000, "dst_addr": "203.0.113.9", "dst_port": 80,
              "proto": "tcp", "app_proto": "http", "bytes": 512, "packets": 4, "duration_ms": 50,
              "attrs": {"method": "GET", "host": "beacon.example.com", "uri": "/gate.php",
                        "status_code": "200"}}],
    "notice": [{"ts_ms": WS1 + 55_000, "sensor_id": "sensor-a", "iface": "eth1", "flow_id": "N1",
                "src_addr": "192.0.2.10", "src_port": None, "dst_addr": "192.0.2.1", "dst_port": None,
                "proto": "tcp", "app_proto": None, "bytes": None, "packets": None, "duration_ms": None,
                "attrs": {"note": "Scan::Port_Scan", "msg": "192.0.2.10 scanned at least 15 unique ports"}}],
    "signature": [{"ts_ms": WS1 + 20_000, "sensor_id": "sensor-a", "iface": "eth1", "flow_id": "9001",
                   "src_addr": "198.51.100.66", "src_port": 51234, "dst_addr": "192.0.2.10", "dst_port": 443,
                   "proto": "tcp", "app_proto": "tls", "bytes": 22200, "packets": 20, "duration_ms": None,
                   "attrs": {"sid": "2027865", "rev": "3",
                             "signature": "ET EXPLOIT Possible nginx HTTP/2 Heap Overflow",
                             "category": "A Network Trojan was detected", "severity": "1",
                             "action": "allowed"}}],
}
LOG_KIND = {"conn": "flow", "flow": "flow", "dns": "dns", "ssl": "tls", "tls": "tls", "http": "http",
            "notice": "notice", "signature": "signature"}

DNS_QUERIES = [
    {"ts_ms": WS1 + 60_000, "sensor_id": "sensor-a", "src_addr": "192.0.2.10", "src_port": 5353,
     "dst_addr": "192.0.2.1", "dst_port": 53, "query": "beacon.example.com", "qtype": "A", "rcode": "NOERROR", "answers": ""},
    {"ts_ms": WS1 - 200_000, "sensor_id": "sensor-a", "src_addr": "192.0.2.11", "src_port": 5354,
     "dst_addr": "192.0.2.1", "dst_port": 53, "query": "example.com", "qtype": "A", "rcode": "NOERROR", "answers": ""},
]

MODELS = {
    "now_ms": NOW_MS,
    "faults": 1,
    "detectors": [
        {"detector": "adaptive_baseline", "model_id": "adaptive_baseline@v1", "calibration": "calibrated",
         "rows_24h": 120, "anomalies_24h": 3, "last_window_ms": WS1, "status": "ok", "fault": False},
        {"detector": "first_seen_egress.destination", "model_id": "first_seen_egress.destination@v1",
         "calibration": "deterministic", "rows_24h": 1, "anomalies_24h": 1, "last_window_ms": WS1,
         "status": "ok", "fault": False},
        {"detector": "first_seen_egress.dns", "model_id": "first_seen_egress.dns@v1",
         "calibration": "deterministic", "rows_24h": 1, "anomalies_24h": 1, "last_window_ms": WS1,
         "status": "ok", "fault": False},
        {"detector": "first_seen_egress.ja4", "model_id": "first_seen_egress.ja4@v1",
         "calibration": "deterministic", "rows_24h": 0, "anomalies_24h": 0, "last_window_ms": 0,
         "status": "no-data", "fault": True},
        {"detector": "inbound_burst", "model_id": "inbound_burst@v1", "calibration": "deterministic",
         "rows_24h": 2, "anomalies_24h": 2, "last_window_ms": WS1, "status": "ok", "fault": False},
        {"detector": "host_restart_churn", "model_id": "host_restart_churn@v1", "calibration": "deterministic",
         "rows_24h": 1, "anomalies_24h": 1, "last_window_ms": WS1, "status": "ok", "fault": False},
    ],
    "calibrations": [
        {"detector": "adaptive_baseline", "model_id": "adaptive_baseline@v1",
         "stratum": "host:192.0.2.12", "n": 108, "alpha": 0.01, "far": 0.0, "far_lo": 0.0, "far_hi": 0.104,
         "threshold_score": 3.1, "status": "calibrated",
         "note": "prequential 70/30 split; Wilson 95% CI; conformal alpha 0.01", "last_computed_ms": NOW_MS - 600_000},
        {"detector": "adaptive_baseline", "model_id": "adaptive_baseline@v1",
         "stratum": "host:192.0.2.13", "n": 8, "alpha": 0.01, "far": -1.0, "far_lo": -1.0, "far_hi": -1.0,
         "threshold_score": -1.0, "status": "held",
         "note": "prequential 70/30 split; Wilson 95% CI; conformal alpha 0.01", "last_computed_ms": NOW_MS - 600_000},
    ],
    "signature_feeds": [{"sensor_id": "sensor-a", "alerts": 2, "last_ts_ms": NOW_MS - 300_000}],
}

SENSORS = {
    "sensors": [
        {"sensor_id": "sensor-a", "name": "sensor-a", "online": True, "armed": True,
         "applied_revision": "rev1", "drift": [], "last_seen_ms": NOW_MS - 60_000,
         "cert": {"not_after_ms": NOW_MS + 20 * 86_400_000},
         "extensions": [{"id": "suricata", "package": "suricata", "installed": True, "version": "7.0.10"}],
         "spec": {"capture_iface": "eth1"},
         "status": {"version": "0.1.0+stub0000", "last_error": "", "zeek_running": True, "armed": True}},
        {"sensor_id": "sensor-b", "name": "sensor-b", "online": True, "armed": True,
         "applied_revision": "rev1", "drift": ["policy drift: applied_revision != desired_revision"],
         "last_seen_ms": NOW_MS - 120_000, "cert": {"not_after_ms": NOW_MS + 10 * 86_400_000},
         "extensions": [], "spec": {"capture_iface": "eth1"},
         "status": {"version": "0.1.0+stub0000", "last_error": "", "zeek_running": True, "armed": True}},
    ]
}

NOW = {
    "clickhouse": True, "version": "0.1.0", "commit": "stub0000",
    "sensors": {"armed": 2, "online": 2, "total": 2},
    "episodes": {"by_status": {"open": 1, "acknowledged": 1}, "open": 1, "total": 2},
    "policies": {"compile_error": None, "enabled": 1, "revision": "rev1", "total": 1},
    "traffic": {"events": 1234, "last_event_ms": NOW_MS - 60_000},
    "analyzer": {"last_run_ms": NOW_MS - 60_000, "last_window_ms": WS1, "runs": 10},
}

AUDIT = [
    {"id": 109, "ts_ms": NOW_MS - 120_000, "actor": "token:fathom-propose", "action": "proposal.create",
     "target": "bp_00000000deadbeef", "reason": "fathom: beaconing to 203.0.113.9",
     "before": None, "after": {"host": "203.0.113.9"}, "hash": "0" * 64},
    {"id": 108, "ts_ms": NOW_MS - 600_000, "actor": "admin", "action": "policy.create",
     "target": "p_000000000001", "reason": "block 203.0.113.9 for 60 minutes",
     "before": None, "after": {"source": "203.0.113.9"}, "hash": "1" * 64},
]

PROPOSALS = [
    {"id": "bp_00000000deadbeef", "created_ms": NOW_MS - 300_000, "host": "203.0.113.9",
     "reason": "fathom: steady beacon at a fixed interval with near zero payload",
     "evidence": "ep_0000000000a1", "ttl_minutes": 60, "requested_by": "token:fathom-propose",
     "status": "pending", "decided_by": None, "decided_ms": None, "decision_reason": None, "policy_id": None},
]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002, ANN002
        """Keep the stub quiet so test output stays readable."""

    def _send(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def _params(self):
        parsed = urllib.parse.urlsplit(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query)

    def _authed(self, path):
        if path == "/api/v1/health":
            return True
        header = self.headers.get("Authorization") or ""
        return header.startswith("Bearer ") and len(header) > len("Bearer ")

    def do_GET(self):  # noqa: N802
        path, query = self._params()
        if not self._authed(path):
            return self._send(401, {"error": "missing API token"})
        if path == "/api/v1/health":
            return self._send(200, {"ok": True, "clickhouse": True, "version": "0.1.0", "commit": "stub0000"})
        if path == "/api/v1/auth/me":
            return self._send(200, {"username": "token:stub-read", "role": "viewer", "via": "token"})
        if path == "/api/v1/now":
            return self._send(200, NOW)
        if path == "/api/v1/sensors":
            return self._send(200, SENSORS)
        if path == "/api/v1/episodes":
            return self._send(200, {"episodes": [EP1, EP2]})
        if path.startswith("/api/v1/episodes/"):
            ep_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            for episode in (EP1, EP2):
                if episode["id"] == ep_id:
                    return self._send(200, {"episode": episode, "reviews": REVIEWS.get(ep_id, [])})
            return self._send(404, {"error": "no such episode"})
        if path == "/api/v1/detections":
            rows = list(DETECTIONS)
            detector = (query.get("detector") or [""])[0]
            if detector:
                rows = [r for r in rows if r["detector"] == detector]
            anomalous = (query.get("anomalous") or [""])[0]
            if anomalous in ("0", "1"):
                rows = [r for r in rows if int(r["anomalous"]) == int(anomalous)]
            limit = int((query.get("limit") or ["100"])[0])
            return self._send(200, {"hours": int((query.get("hours") or ["24"])[0]), "detections": rows[:limit]})
        if path == "/api/v1/flows":
            rows = list(FLOWS)
            for key in ("src", "dst", "host", "port"):
                want = (query.get(key) or [""])[0]
                if not want:
                    continue
                if key == "port":
                    rows = [r for r in rows if str(r["src_port"]) == want or str(r["dst_port"]) == want]
                elif key == "host":
                    rows = [r for r in rows if r["src_addr"] == want or r["dst_addr"] == want]
                else:
                    rows = [r for r in rows if r[f"{key}_addr"] == want]
            limit = int((query.get("limit") or ["100"])[0])
            return self._send(200, {"hours": int((query.get("hours") or ["24"])[0]), "flows": rows[:limit]})
        if path.startswith("/api/v1/zeek/"):
            log = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            kind = LOG_KIND.get(log)
            if kind is None:
                return self._send(400, {"error": f'unknown log "{log}" (conn, dns, ssl, http, notice, signature)'})
            rows = list(ZEEK[kind])
            host = (query.get("host") or [""])[0]
            if host:
                rows = [r for r in rows if r["src_addr"] == host or r["dst_addr"] == host]
            limit = int((query.get("limit") or ["100"])[0])
            return self._send(200, {"log": log, "kind": kind, "hours": int((query.get("hours") or ["24"])[0]),
                                    "events": rows[:limit]})
        if path == "/api/v1/dns":
            rows = list(DNS_QUERIES)
            host = (query.get("host") or [""])[0]
            if host:
                rows = [r for r in rows if r["src_addr"] == host]
            needle = (query.get("query") or [""])[0].lower()
            if needle:
                rows = [r for r in rows if needle in r["query"].lower()]
            limit = int((query.get("limit") or ["100"])[0])
            return self._send(200, {"hours": int((query.get("hours") or ["24"])[0]), "queries": rows[:limit]})
        if path.startswith("/api/v1/hosts/"):
            addr = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            try:
                ipaddress.ip_address(addr)
            except ValueError:
                return self._send(400, {"error": "host must be an IP literal"})
            return self._send(200, {
                "host": addr,
                "role": "server-inbound-only",
                "assets": [{"product": "nginx", "version": "1.30.2",
                            "exposure": [{"cve": "CVE-2026-123007", "cvss": 9.8,
                                          "summary": "HTTP/2 heap overflow reachable by a dynamic exploit",
                                          "fixed_note": "Upgrade to 1.31.9 (mainline) or 1.30.7 (stable)."}]}],
                "episodes": [EP1] if addr == "192.0.2.10" else [],
                "traffic_24h": {"bytes_in": 45600, "bytes_out": 5000, "dns_events": 1, "flows_in": 12,
                                "flows_out": 1, "last_seen_ms": WS1 + 70_000},
                "top_peers": [{"peer": "198.51.100.66", "flows_out": 0, "flows_in": 12, "bytes_out": 0, "bytes_in": 3600},
                              {"peer": "203.0.113.9", "flows_out": 1, "flows_in": 0, "bytes_out": 5000, "bytes_in": 0}],
                "top_ports": [{"port": 443, "flows": 13, "bytes": 8600}],
                "top_dns": [{"query": "beacon.example.com", "hits": 1}],
                "signatures": [{"sid": "2027865", "signature": "ET EXPLOIT Possible nginx HTTP/2 Heap Overflow",
                                "category": "A Network Trojan was detected", "alerts": 2, "last_ts_ms": WS1 + 20_000}],
            })
        if path == "/api/v1/top-talkers":
            return self._send(200, {
                "hours": int((query.get("hours") or ["24"])[0]),
                "top_sources": [{"host": "192.0.2.10", "flows": 1, "bytes": 5000, "packets": 12},
                                {"host": "198.51.100.66", "flows": 2, "bytes": 812, "packets": 11}],
                "top_destinations": [{"host": "192.0.2.10", "flows": 2, "bytes": 812},
                                     {"host": "203.0.113.9", "flows": 1, "bytes": 5000}],
                "protocols": [{"app_proto": "tls", "flows": 3, "bytes": 5812}],
                "ports": [{"port": 443, "flows": 3, "bytes": 5812}],
                "event_kinds": [{"kind": "flow", "events": 1200}, {"kind": "dns", "events": 34}],
            })
        if path == "/api/v1/models":
            return self._send(200, MODELS)
        if path == "/api/v1/audit":
            return self._send(200, {"audit": AUDIT})
        if path == "/api/v1/audit/verify":
            return self._send(200, {"ok": True, "entries": 109, "broken_at": None})
        if path == "/api/v1/proposals":
            return self._send(200, {"proposals": PROPOSALS})
        return self._send(404, {"error": "the stub does not serve this path"})

    def do_POST(self):  # noqa: N802
        path, _query = self._params()
        if not self._authed(path):
            return self._send(401, {"error": "missing API token"})
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            return self._send(400, {"error": "body is not JSON"})
        if path == "/api/v1/proposals":
            host = str(body.get("host") or "").strip()
            reason = str(body.get("reason") or "").strip()
            ip_part, _, prefix = host.partition("/")
            try:
                ipaddress.IPv4Address(ip_part)
                if prefix and (not prefix.isdigit() or int(prefix) > 32):
                    raise ValueError
            except ValueError:
                return self._send(400, {"error": "host must be an IPv4 address or CIDR"})
            if not reason:
                return self._send(400, {"error": "a reason is required"})
            ttl = int(body.get("ttl_minutes") or 0)
            return self._send(200, {"proposal": {
                "id": "bp_00000000deadbeef", "created_ms": NOW_MS, "host": host, "reason": reason,
                "evidence": str(body.get("evidence") or ""), "ttl_minutes": ttl,
                "requested_by": "token:stub-propose", "status": "pending",
                "decided_by": None, "decided_ms": None, "decision_reason": None, "policy_id": None,
            }})
        return self._send(404, {"error": "the stub does not serve this path"})


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    port = server.server_address[1]
    print(f"stub console listening on http://{args.host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
