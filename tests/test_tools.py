"""What each tool returns, what it refuses, and what it says when a read fails.

These call the decorated functions directly against a double. The stdio path,
where a real client asks for the tool and the server dispatches it, is covered in
test_server_process.py; this file is about the text the model receives.
"""

from __future__ import annotations

import pytest

import server


def test_list_episodes_renders_corroboration_severity_exposure_and_signatures(stub_env):
    text = server.list_episodes(hours=24, limit=5)

    assert text.startswith("Episodes in the last 24h, newest first (2 returned):")
    assert "192.0.2.10" in text and "ep_0000000000a1" in text
    assert "severity high" in text
    assert "3 independent families corroborated: first_seen_egress.destination, first_seen_egress.dns, inbound_burst" in text
    assert "exposure: CVE-2026-123007" in text
    assert "signature evidence: 2 alert(s), sid(s) 2027865" in text
    assert "playbook: Suspected server compromise" in text
    assert "None" not in text


def test_a_single_family_episode_is_not_called_corroborated(stub_env):
    text = server.list_episodes(hours=24, limit=5)

    assert "one family only, corroborated by nothing else: inbound_burst" in text
    assert "severity medium" in text


def test_list_detections_counts_anomalies_and_shows_calibration(stub_env):
    text = server.list_detections(hours=24, limit=10)

    assert text.startswith("Detections in the last 24h (5 returned, 4 anomalous):")
    assert "ANOMALOUS" in text and "evidence" in text
    assert "adaptive_baseline" in text and "calibrated" in text and "held" in text
    assert "None" not in text


def test_list_detections_can_filter_by_detector(stub_env):
    text = server.list_detections(hours=24, limit=10, detector="adaptive_baseline")

    assert "detector adaptive_baseline" in text
    assert "(2 returned, 1 anomalous)" in text
    assert "first_seen_egress" not in text


def test_get_episode_evidence_renders_the_whole_chain(stub_env):
    text = server.get_episode_evidence("ep_0000000000a1")

    assert text.startswith("Episode ep_0000000000a1 — 192.0.2.10 — severity high — status open")
    assert "families (3):" in text
    assert "first_seen_egress.destination  ANOMALOUS strong" in text
    assert "calibration (primary): status deterministic n=0" in text
    assert "CVE-2026-123007" in text and "nginx 1.30.2" in text
    assert "1. Confirm the exposed service" in text
    assert "sid 2027865 rev 3 ET EXPLOIT Possible nginx HTTP/2 Heap Overflow" in text
    assert "acknowledged by admin — investigating the nginx host" in text
    assert "None" not in text


def test_a_404_episode_is_a_sentence(stub_env):
    text = server.get_episode_evidence("ep_missing")
    assert "fathom could not complete that read" in text
    assert "404" in text
    assert "Traceback" not in text


def test_hunt_flows_renders_canonical_flows(stub_env):
    text = server.hunt_flows(host="192.0.2.10", hours=24, limit=5)

    assert text.startswith("Flows for host 192.0.2.10 in the last 24h (3 returned):")
    assert "198.51.100.66:51234" in text
    assert "192.0.2.10:443" in text
    assert "812" in text and "SF" in text


def test_hunt_flows_filters_by_src(stub_env):
    text = server.hunt_flows(src="198.51.100.66", hours=24, limit=5)

    assert "(2 returned):" in text
    assert "203.0.113.9" not in text


def test_hunt_flows_refuses_an_unfiltered_query_without_calling(stub_env, console, monkeypatch):
    monkeypatch.setenv("WEIRVERN_API_URL", console.base)
    monkeypatch.setenv("WEIRVERN_TOKEN", "stub-token")

    text = server.hunt_flows()

    assert "needs a filter" in text
    assert "host" in text and "src" in text and "port" in text
    assert console.records == []


def test_get_host_reports_role_assets_exposure_traffic_peers_dns_signatures_episodes(stub_env):
    text = server.get_host("192.0.2.10")

    assert text.startswith("Host 192.0.2.10:")
    assert "role: server-inbound-only" in text
    assert "traffic (24h): flows out 1 in 12, bytes out 5000 in 45600, dns events 1" in text
    assert "declared assets:" in text and "nginx" in text and "CVE-2026-123007" in text
    assert "top peers:" in text and "198.51.100.66" in text
    assert "top ports:" in text and "443" in text
    assert "beacon.example.com" in text
    assert "signature evidence:" in text and "2027865" in text
    assert "recent episodes:" in text and "ep_0000000000a1" in text
    assert "None" not in text


def test_query_zeek_uses_per_log_columns(stub_env):
    dns = server.query_zeek("dns", hours=24, limit=5)
    assert dns.startswith("Zeek dns log (dns events), last 24h (1 returned):")
    assert "192.0.2.10" in dns and "beacon.example.com" in dns and "NOERROR" in dns
    assert "{" not in dns

    tls = server.query_zeek("ssl", hours=24, limit=5)
    assert "Zeek ssl log (tls events)" in tls
    assert "beacon.example.com" in tls and "TLSv13" in tls
    assert "t13d1516h2_8daaf6152771_b186095e22b6" in tls

    conn = server.query_zeek("conn", hours=24, limit=5)
    assert "Zeek conn log (flow events)" in conn
    assert "198.51.100.66" in conn and "SF" in conn

    http = server.query_zeek("http", hours=24, limit=5)
    assert "GET" in http and "/gate.php" in http

    sig = server.query_zeek("signature", hours=24, limit=5)
    assert "ET EXPLOIT Possible nginx HTTP/2 Heap Overflow" in sig and "allowed" in sig


def test_an_unknown_zeek_log_is_a_sentence(stub_env):
    text = server.query_zeek("bogus")
    assert "fathom could not complete that read" in text
    assert "400" in text


def test_top_talkers_renders_every_section(stub_env):
    text = server.top_talkers(hours=24, limit=5)

    assert text.startswith("Traffic shape over the last 24h:")
    assert "top sources by bytes:" in text and "192.0.2.10" in text and "5000" in text
    assert "top destinations by flows:" in text
    assert "protocols (app_proto):" in text and "tls" in text
    assert "busiest destination ports:" in text and "443" in text
    assert "event kinds:" in text and "flow" in text
    assert "{" not in text


def test_dns_names_renders_queries_and_can_filter_by_host(stub_env):
    text = server.dns_names(hours=24, limit=5)
    assert text.startswith("Names resolved in the last 24h (2 returned):")
    assert "beacon.example.com" in text and "NOERROR" in text

    only = server.dns_names(hours=24, limit=5, host="192.0.2.10")
    assert only.startswith("Names resolved in the last 24h by 192.0.2.10 (1 returned):")
    assert "example.com" in only


def test_alert_audit_summarises_fleet_detectors_calibration_feeds_and_audit(stub_env):
    text = server.alert_audit(hours=24, limit=5)

    assert text.startswith("Pipeline audit for the last 24h:")
    assert "fleet: 2/2 sensors online, 2 armed" in text
    assert "sensor-a" in text and "sensor-b" in text
    assert "detectors: 1 fault(s) of 6 detectors" in text
    assert "first_seen_egress.ja4" in text and "no-data" in text
    assert "calibration strata: 1 calibrated, 1 held" in text
    assert "host:192.0.2.12" in text and "0.00%" in text
    assert "host:192.0.2.13" in text and "held" in text and "10m ago" in text
    assert "signature feeds (Suricata EVE):" in text and "fresh" in text
    assert "audit chain: ok (109 entries)" in text
    assert "recent audit:" in text and "proposal.create" in text and "token:fathom-propose" in text
    assert "episodes: 1 open of 2" in text
    assert "policies: 1 enabled of 1 (revision rev1)" in text
    assert "ClickHouse ok" in text and "hub 0.1.0+stub0000" in text


def test_propose_block_says_what_it_actually_did(stub_env):
    text = server.propose_block("203.0.113.9", "steady beacon", evidence="ep_0000000000a1",
                                ttl_minutes=60)

    assert "Proposed blocking 203.0.113.9" in text
    assert "bp_00000000deadbeef" in text
    assert "NOTHING IS BLOCKED YET" in text
    assert "60 min" in text
    assert "token:stub-propose" in text


def test_propose_block_reports_an_indefinite_proposal(stub_env):
    text = server.propose_block("203.0.113.9", "steady beacon")
    assert "indefinite" in text


def test_a_403_on_propose_block_reads_as_a_role_problem(console, monkeypatch):
    monkeypatch.setenv("WEIRVERN_API_URL", console.base)
    monkeypatch.setenv("WEIRVERN_TOKEN", "viewer-token")
    console.route("/api/v1/proposals", status=403, payload={"error": "admin access is required"})

    text = server.propose_block("203.0.113.9", "steady beacon")

    assert "fathom could not file that proposal" in text
    assert "403" in text
    assert "Traceback" not in text


def test_an_empty_episode_list_is_named_as_an_answered_empty(console, monkeypatch):
    monkeypatch.setenv("WEIRVERN_API_URL", console.base)
    monkeypatch.setenv("WEIRVERN_TOKEN", "stub-token")
    console.route("/api/v1/episodes", payload={"episodes": []})

    text = server.list_episodes(hours=24)

    assert "No episode matched the last 24h" in text
    assert "list_detections" in text
    assert "quiet" in text.lower()


def test_a_renamed_episode_list_is_reported_as_a_contract_change(console, monkeypatch):
    monkeypatch.setenv("WEIRVERN_API_URL", console.base)
    monkeypatch.setenv("WEIRVERN_TOKEN", "stub-token")
    console.route("/api/v1/episodes", payload={"items": []})

    text = server.list_episodes(hours=24)

    assert "shape fathom does not understand" in text


READ_PATHS = (
    "/api/v1/episodes",
    "/api/v1/episodes/ep_0000000000a1",
    "/api/v1/detections",
    "/api/v1/flows",
    "/api/v1/hosts/192.0.2.10",
    "/api/v1/zeek/dns",
    "/api/v1/top-talkers",
    "/api/v1/dns",
    "/api/v1/now",
    "/api/v1/sensors",
    "/api/v1/models",
    "/api/v1/audit",
    "/api/v1/audit/verify",
)

READ_CALLS = {
    "list_episodes": lambda: server.list_episodes(),
    "list_detections": lambda: server.list_detections(),
    "get_episode_evidence": lambda: server.get_episode_evidence("ep_0000000000a1"),
    "hunt_flows": lambda: server.hunt_flows(host="192.0.2.10"),
    "get_host": lambda: server.get_host("192.0.2.10"),
    "query_zeek": lambda: server.query_zeek(),
    "top_talkers": lambda: server.top_talkers(),
    "dns_names": lambda: server.dns_names(),
    "alert_audit": lambda: server.alert_audit(),
}


@pytest.mark.parametrize("name", sorted(READ_CALLS))
def test_a_refused_credential_is_a_sentence_in_every_read_tool(console, monkeypatch, name):
    monkeypatch.setenv("WEIRVERN_API_URL", console.base)
    monkeypatch.setenv("WEIRVERN_TOKEN", "wrong-token")
    for path in READ_PATHS:
        console.route(path, status=401, payload={"error": "unknown or revoked API token"})

    text = READ_CALLS[name]()

    assert "fathom could not complete that read" in text
    assert "401" in text
    assert "Traceback" not in text


def test_the_tools_write_nothing_to_stdout(stub_env, capsys):
    for name, call in READ_CALLS.items():
        text = call()
        assert text, f"{name} returned nothing"
    server.propose_block("203.0.113.9", "steady beacon")

    captured = capsys.readouterr()
    assert captured.out == ""
