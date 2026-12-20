"""The Weirvern OS client: credential selection, request shapes, and what it sends."""

from __future__ import annotations

import json
import urllib.parse

import pytest

import client


def _query(record: dict) -> dict[str, list[str]]:
    return urllib.parse.parse_qs(urllib.parse.urlsplit(record["path"]).query)


@pytest.fixture
def api(console, monkeypatch):
    """A recording hub, with an API token configured."""
    monkeypatch.setenv("WEIRVERN_API_URL", console.base)
    monkeypatch.setenv("WEIRVERN_TOKEN", "test-token-value")
    return console


def test_base_url_is_required_rather_than_guessed(monkeypatch):
    with pytest.raises(client.WeirvernError) as caught:
        client.base_url()
    assert "WEIRVERN_API_URL is not set" in str(caught.value)


def test_base_url_strips_a_trailing_slash(monkeypatch):
    monkeypatch.setenv("WEIRVERN_API_URL", "https://console.example.com/")
    assert client.base_url() == "https://console.example.com"


def test_the_api_token_travels_as_a_bearer_credential(api):
    api.route("/api/v1/now", payload={"clickhouse": True})
    assert client.now() == {"clickhouse": True}

    record = api.requests_for("/api/v1/now")[0]
    assert record["method"] == "GET"
    assert record["headers"]["authorization"] == "Bearer test-token-value"
    assert "x-weirvern-token" not in record["headers"]
    assert "x-weirvern-session" not in record["headers"]


def test_a_token_file_is_read_and_sent(api, monkeypatch, tmp_path):
    token_file = tmp_path / "agent-token"
    token_file.write_text("token-from-a-file\n", encoding="utf-8")
    monkeypatch.delenv("WEIRVERN_TOKEN")
    monkeypatch.setenv("WEIRVERN_TOKEN_FILE", str(token_file))
    api.route("/api/v1/now", payload={})

    client.now()

    sent = api.requests_for("/api/v1/now")[0]
    assert sent["headers"]["authorization"] == "Bearer token-from-a-file"


def test_an_empty_token_file_is_refused(api, monkeypatch, tmp_path):
    token_file = tmp_path / "empty-token"
    token_file.write_text("   \n", encoding="utf-8")
    monkeypatch.delenv("WEIRVERN_TOKEN")
    monkeypatch.setenv("WEIRVERN_TOKEN_FILE", str(token_file))

    with pytest.raises(client.WeirvernError) as caught:
        client.now()
    assert "is empty" in str(caught.value)


def test_a_missing_token_file_names_the_path(api, monkeypatch, tmp_path):
    missing = tmp_path / "nope"
    monkeypatch.delenv("WEIRVERN_TOKEN")
    monkeypatch.setenv("WEIRVERN_TOKEN_FILE", str(missing))

    with pytest.raises(client.WeirvernError) as caught:
        client.now()
    assert str(missing) in str(caught.value)


def test_no_credential_explains_the_token_options_without_calling(console, monkeypatch):
    monkeypatch.setenv("WEIRVERN_API_URL", console.base)

    with pytest.raises(client.WeirvernError) as caught:
        client.now()
    message = str(caught.value)
    assert "WEIRVERN_TOKEN_FILE" in message
    assert "WEIRVERN_TOKEN" in message
    assert console.records == []


def test_health_needs_no_credential(console, monkeypatch):
    monkeypatch.setenv("WEIRVERN_API_URL", console.base)
    console.route("/api/v1/health", payload={"ok": True})

    assert client.health() == {"ok": True}
    record = console.records[0]
    assert "authorization" not in record["headers"]


def test_flows_sends_only_the_filters_it_was_given(api):
    api.route("/api/v1/flows", payload={"flows": []})

    client.flows(host="192.0.2.10", port=443, hours=12)

    query = _query(api.requests_for("/api/v1/flows")[0])
    assert query == {"hours": ["12"], "host": ["192.0.2.10"], "port": ["443"]}


def test_detections_forwards_its_filters(api):
    api.route("/api/v1/detections", payload={"detections": []})

    client.detections(hours=6, limit=5, detector="adaptive_baseline")

    query = _query(api.requests_for("/api/v1/detections")[0])
    assert query == {"hours": ["6"], "limit": ["5"], "detector": ["adaptive_baseline"]}


def test_host_uses_the_path_form(api):
    api.route("/api/v1/hosts/192.0.2.10", payload={})

    client.host("192.0.2.10")

    record = api.requests_for("/api/v1/hosts/192.0.2.10")[0]
    assert record["method"] == "GET"
    assert "?" not in record["path"]


def test_episode_uses_the_path_form(api):
    api.route("/api/v1/episodes/ep_abc123", payload={})

    client.episode("ep_abc123")

    assert api.requests_for("/api/v1/episodes/ep_abc123")


def test_zeek_log_selects_the_log_in_the_path(api):
    api.route("/api/v1/zeek/dns", payload={"events": []})

    client.zeek_log("dns", hours=24, limit=5)

    record = api.requests_for("/api/v1/zeek/dns")[0]
    assert _query(record) == {"hours": ["24"], "limit": ["5"]}


@pytest.mark.parametrize("name,path", [
    ("episodes", "/api/v1/episodes"),
    ("dns", "/api/v1/dns"),
    ("audit", "/api/v1/audit"),
    ("top_talkers", "/api/v1/top-talkers"),
])
def test_summary_reads_send_their_window(api, name, path):
    api.route(path, payload={})

    getattr(client, name)(hours=6)

    assert _query(api.requests_for(path)[0]) == {"hours": ["6"]}


def test_propose_block_posts_the_record(api):
    api.route("/api/v1/proposals", status=200, payload={"proposal": {}})

    client.propose_block("192.0.2.10", "steady beacon", evidence="ep_1", ttl_minutes=60)

    record = api.requests_for("/api/v1/proposals")[0]
    assert record["method"] == "POST"
    assert record["headers"]["content-type"] == "application/json"
    assert record["headers"]["authorization"] == "Bearer test-token-value"
    assert record["body"] == {
        "host": "192.0.2.10",
        "reason": "steady beacon",
        "evidence": "ep_1",
        "ttl_minutes": 60,
    }


def test_urlopen_is_given_a_bounded_timeout(api, monkeypatch):
    seen: dict = {}

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return json.dumps({"ok": True}).encode()

    def fake_urlopen(request, timeout=None, context=None):
        seen["timeout"] = timeout
        return _Response()

    monkeypatch.setattr(client.urllib.request, "urlopen", fake_urlopen)

    assert client.health() == {"ok": True}
    assert seen["timeout"] == 25


def test_a_missing_ca_bundle_is_reported_not_raised_as_a_traceback(api, monkeypatch, tmp_path):
    monkeypatch.setenv("WEIRVERN_API_URL", "https://console.example.com")
    monkeypatch.setenv("WEIRVERN_CA_BUNDLE", str(tmp_path / "missing-ca.pem"))

    with pytest.raises(client.WeirvernError) as caught:
        client.health()
    message = str(caught.value)
    assert "Could not load the CA bundle" in message
    assert "missing-ca.pem" in message


def test_the_client_names_itself(api):
    api.route("/api/v1/now", payload={})
    client.now()

    record = api.requests_for("/api/v1/now")[0]
    assert record["headers"]["user-agent"] == client.USER_AGENT
    assert "python-urllib" not in record["headers"]["user-agent"].lower()
