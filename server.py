"""fathom: an MCP server over the Weirvern OS read API.

fathom gives an agent hands on a network security appliance that already collects
canonical events (flows, DNS, TLS, HTTP, signatures), detector decisions and
corroborated episodes. Nine tools read; one writes, and it files a block proposal
that an operator must approve — nothing is blocked by an agent.

Every tool returns a short block of text rather than raw JSON. The model reads
these strings, so each one says what was asked, what came back, and, when a read
fails, what to check. Field names are the Weirvern OS API's (`/api/v1/...`).

Nothing in this file may print to stdout: stdout carries the stdio protocol. Use
client._log, which writes to stderr.
"""

import json
from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP

import client

mcp = FastMCP("fathom")


def _fail(exc):
    """Turn a read error into a sentence the model can act on."""
    return f"fathom could not complete that read. {exc}"


def _proposal_fail(exc):
    """Turn a failed write into a sentence the model can act on."""
    return f"fathom could not file that proposal. {exc}"


def _fmt_ms(ms):
    """Format an epoch-milliseconds timestamp as a UTC string."""
    try:
        value = int(ms)
    except (TypeError, ValueError):
        return str(ms) if ms not in (None, "") else "?"
    if value <= 0:
        return "?"
    return datetime.fromtimestamp(value / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _age_ms(ms, now_ms):
    """Human age of one timestamp relative to another (both epoch ms)."""
    try:
        delta = max(0, int(now_ms) - int(ms))
    except (TypeError, ValueError):
        return "?"
    if delta < 90_000:
        return f"{delta // 1000}s ago"
    if delta < 5_400_000:
        return f"{delta // 60_000}m ago"
    if delta < 172_800_000:
        return f"{delta // 3_600_000}h ago"
    return f"{delta // 86_400_000}d ago"


def _rows(items, fields, limit=20, wide=()):
    """Render a list of dicts as aligned rows.

    A missing value prints as `-` rather than an empty cell: a blank cell is
    indistinguishable from a column that was never filled at all. Fields named
    in `wide` are not cut at the column width.
    """
    if not isinstance(items, list) or not items:
        return "  (nothing in this window)"
    lines = []
    for item in items[:limit]:
        if not isinstance(item, dict):
            continue
        cells = []
        for key in fields:
            value = item.get(key)
            if value is None or value == "":
                cells.append("-")
                continue
            text = str(value)
            cells.append(text if key in wide else text[:38])
        lines.append("  " + "  ".join(cells))
    if len(items) > limit:
        lines.append(f"  ... {len(items) - limit} more not shown")
    return "\n".join(lines)


def _summary(value, limit=16):
    """Render one dict as key and value lines, for payloads that are not lists."""
    if not isinstance(value, dict):
        return f"  {value}"
    lines = []
    for key, item in list(value.items())[:limit]:
        if item is None or item == "" or item == [] or item == {}:
            continue
        if isinstance(item, (list, dict)):
            lines.append(f"  {key}: {json.dumps(item)[:160]}")
        else:
            lines.append(f"  {key}: {item}")
    return "\n".join(lines) or "  (nothing to report)"


def _attrs(row):
    """The event attrs map, or an empty dict."""
    value = row.get("attrs") if isinstance(row, dict) else None
    return value if isinstance(value, dict) else {}


@mcp.tool()
def list_episodes(hours: int = 24, limit: int = 10) -> str:
    """Show corroborated episodes: what grouped into one incident on one host, and the evidence under it.

    START HERE rather than from raw detector rows: the reconciler has already
    corroborated independent families on one host in one window, and re-deriving
    that from individual rows wastes context and misses the grouping.

    A corroborated episode needs two or more anomalous families on the same host
    in the same window; a single family is reported as "one family only,
    corroborated by nothing else", which is a weaker statement than it looks.
    `severity` is the engine's band (high when corroborated, when a declared
    asset has a matching exposure, or when a strong family fired), not a judgement
    this tool makes. `score` is the primary family's score against its threshold.
    Signature evidence (Suricata EVE) is shown as evidence and never contributes
    to scoring. Use get_episode_evidence(episode_id) for the full chain.

    Args:
        hours: how far back to look, 1 to 168. Defaults to 24.
        limit: how many episodes to show, newest first.

    Returns:
        One block per episode with host, window, severity, detector, score,
        corroborating families, role, exposure, signatures and playbook, or a
        sentence explaining why the read failed.
    """
    try:
        payload = client.episodes(hours=hours)
    except client.WeirvernError as exc:
        return _fail(exc)

    found = payload.get("episodes") if isinstance(payload, dict) else None
    if not isinstance(found, list):
        return (
            "The console answered in a shape fathom does not understand (no 'episodes' list). "
            "Treat this as no answer rather than an empty one, and re-check the API shape."
        )
    if not found:
        return (
            f"No episode matched the last {hours}h. That is what the console answered, not proof "
            "the network was quiet: check alert_audit for detector health, or list_detections for "
            "raw rows that never corroborated."
        )

    lines = [f"Episodes in the last {hours}h, newest first ({len(found)} returned):"]
    for ep in found[: max(1, limit)]:
        if not isinstance(ep, dict):
            continue
        ev = ep.get("evidence") if isinstance(ep.get("evidence"), dict) else {}
        contributing = ev.get("contributing") or []
        lines.append("")
        lines.append(
            f"  {ep.get('host') or '?'}  window {_fmt_ms(ep.get('window_start_ms'))}  "
            f"severity {ep.get('severity') or '?'}  detector {ep.get('detector') or '?'}  "
            f"score {ep.get('score')} vs {ep.get('threshold')}  status {ep.get('status') or '?'}  "
            f"[{ep.get('id')}]"
        )
        if contributing:
            names = ", ".join(str(c) for c in contributing)
            if ev.get("corroborated"):
                lines.append(f"    {len(contributing)} independent families corroborated: {names}")
            else:
                lines.append(f"    one family only, corroborated by nothing else: {names}")
        if ev.get("role"):
            lines.append(f"    role: {ev['role']}")
        exposure = [x for x in (ev.get("exposure") or []) if isinstance(x, dict)]
        if exposure:
            lines.append("    exposure: " + ", ".join(str(x.get("cve")) for x in exposure))
        signatures = [x for x in (ev.get("signatures") or []) if isinstance(x, dict)]
        if signatures:
            alerts = sum(int(x.get("alerts") or 0) for x in signatures)
            sids = ", ".join(sorted({str(x.get("sid")) for x in signatures}))
            lines.append(f"    signature evidence: {alerts} alert(s), sid(s) {sids}")
        playbook = ev.get("playbook") if isinstance(ev.get("playbook"), dict) else {}
        if playbook.get("title"):
            lines.append(f"    playbook: {playbook['title']}")
    lines.append("")
    lines.append("  Use get_episode_evidence(episode_id) to read the full evidence chain for one episode.")
    return "\n".join(lines)


@mcp.tool()
def list_detections(hours: int = 24, limit: int = 20, detector: str = "") -> str:
    """List raw detector rows (including non-anomalous evidence rows), newest/highest first.

    Use this when you need the detector's own decisions rather than the grouped
    episode: which detector fired, its score against the threshold, and whether
    its calibration was `calibrated` or `held` (held = not enough history, so it
    cannot alert on that host). Deterministic families (first-seen egress,
    inbound_burst, host_restart_churn) show calibration `deterministic`.

    Args:
        hours: how far back to look, 1 to 168. Defaults to 24.
        limit: how many rows to show.
        detector: optional exact detector name to filter, e.g. adaptive_baseline.

    Returns:
        One line per detection with window, host, detector, score, threshold,
        anomalous flag and calibration, or a sentence explaining why the read failed.
    """
    params = {"hours": hours, "limit": 500}
    if detector and detector.strip():
        params["detector"] = detector.strip()
    try:
        payload = client.detections(**params)
    except client.WeirvernError as exc:
        return _fail(exc)

    rows = payload.get("detections") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return (
            "The console answered in a shape fathom does not understand (no 'detections' list). "
            "Treat this as no answer rather than an empty one."
        )
    anomalous = [r for r in rows if isinstance(r, dict) and int(r.get("anomalous") or 0) == 1]
    scope = f", detector {detector}" if detector else ""
    header = f"Detections in the last {hours}h{scope} ({len(rows)} returned, {len(anomalous)} anomalous):"
    if not rows:
        return header + "\n  (no detector row matched; a held detector still writes evidence rows, so check alert_audit)"

    display = []
    for row in rows[: max(1, limit)]:
        display.append({
            "window": _fmt_ms(row.get("window_start_ms")),
            "host": row.get("host"),
            "detector": row.get("detector"),
            "score": row.get("score"),
            "threshold": row.get("threshold"),
            "flag": "ANOMALOUS" if int(row.get("anomalous") or 0) == 1 else "evidence",
            "calibration": row.get("calibration_status"),
            "n": row.get("calibration_n"),
        })
    body = _rows(display, ("window", "host", "detector", "score", "threshold", "flag",
                           "calibration", "n"), limit)
    return header + "\n" + body


@mcp.tool()
def get_episode_evidence(episode_id: str) -> str:
    """Read one episode's full evidence chain as the console presents it.

    Use this when a specific episode needs defending, or when asked what proof
    exists for it. list_episodes prints each episode's id in brackets.

    The chain is: observed window and role -> detected (detector, models, score vs
    threshold, every family row with its calibration) -> explained (primary
    calibration, exposure, playbook steps, signature evidence) -> ruled (reviews).

    Args:
        episode_id: the episode id, for example ep_f65ab850bd32.

    Returns:
        The evidence chain, or a sentence explaining why the read failed.
    """
    try:
        payload = client.episode(episode_id)
    except client.WeirvernError as exc:
        return _fail(exc)

    episode = payload.get("episode") if isinstance(payload, dict) else None
    if not isinstance(episode, dict):
        return (
            "The console answered in a shape fathom does not understand (no 'episode' object). "
            "Treat this as no answer rather than an empty one."
        )
    ev = episode.get("evidence") if isinstance(episode.get("evidence"), dict) else {}
    lines = [
        f"Episode {episode.get('id')} — {episode.get('host')} — severity {episode.get('severity')} "
        f"— status {episode.get('status')}"
    ]
    lines.append(
        f"  window: {_fmt_ms(episode.get('window_start_ms'))} to {_fmt_ms(episode.get('window_end_ms'))}"
    )
    lines.append(
        f"  score {episode.get('score')} vs threshold {episode.get('threshold')} · "
        f"detector {episode.get('detector')} · models {episode.get('model_id')}"
    )
    lines.append(f"  role: {ev.get('role') or 'unknown (not declared)'}")

    families = [f for f in (ev.get("families") or []) if isinstance(f, dict)]
    if families:
        lines.append(f"  families ({len(families)}):")
        for fam in families:
            cal = fam.get("calibration") if isinstance(fam.get("calibration"), dict) else {}
            flag = "ANOMALOUS" if fam.get("anomalous") else "evidence"
            strong = " strong" if fam.get("strong") else ""
            lines.append(
                f"    - {fam.get('detector')}  {flag}{strong}  score {fam.get('score')} vs {fam.get('threshold')}  "
                f"calibration {cal.get('status')} n={cal.get('n')}  {fam.get('detail') or ''}"
            )
    else:
        lines.append("  families: none recorded on the episode")

    cal = ev.get("calibration") if isinstance(ev.get("calibration"), dict) else {}
    cal_far = cal.get("far")
    far_text = "n/a" if cal_far is None else str(cal_far)
    lines.append(f"  calibration (primary): status {cal.get('status')} n={cal.get('n')} far={far_text}")

    exposure = [x for x in (ev.get("exposure") or []) if isinstance(x, dict)]
    if exposure:
        lines.append("  exposure:")
        for item in exposure:
            lines.append(
                f"    - {item.get('product')} {item.get('version')} is affected by {item.get('cve')} "
                f"(CVSS {item.get('cvss')}): {item.get('fixed_note') or ''}"
            )

    playbook = ev.get("playbook") if isinstance(ev.get("playbook"), dict) else {}
    if playbook.get("title"):
        lines.append(f"  playbook: {playbook['title']}")
        for index, step in enumerate(playbook.get("steps") or [], 1):
            lines.append(f"    {index}. {step}")

    signatures = [x for x in (ev.get("signatures") or []) if isinstance(x, dict)]
    if signatures:
        lines.append("  signature evidence (Suricata EVE — separate evidence family, never scoring):")
        for sig in signatures:
            lines.append(
                f"    - sid {sig.get('sid')} rev {sig.get('rev')} {sig.get('signature')} — "
                f"{sig.get('category')} — severity {sig.get('severity')} — x{sig.get('alerts')}"
            )

    reviews = [r for r in (payload.get("reviews") or []) if isinstance(r, dict)]
    if reviews:
        lines.append("  reviews:")
        for review in reviews:
            lines.append(
                f"    - {review.get('status')} by {review.get('actor')} — {review.get('reason')} "
                f"({_fmt_ms(review.get('ts_ms'))})"
            )
    else:
        lines.append("  reviews: none yet")
    return "\n".join(lines)


@mcp.tool()
def hunt_flows(host: str = "", src: str = "", dst: str = "", port: int = 0, hours: int = 24,
               limit: int = 25) -> str:
    """Search canonical flow events for a host, a source, a destination or a port.

    Use this when asked who a host talked to, whether it reached somewhere it
    should not have, or what happened on a port. fathom refuses an unfiltered
    flow query on purpose: that would be a whole-segment dump, not a hunt.

    Args:
        host: an address; matches flows where it is either the source or the destination.
        src: the source address to match.
        dst: the destination address to match.
        port: a port number (matches either side), or 0 for any.
        hours: how far back to search, 1 to 168.
        limit: how many flows to show.

    Returns:
        One line per flow with time, endpoints, protocol, bytes and packets, or a
        sentence explaining why the search failed.
    """
    if not (host or src or dst or port):
        return (
            "fathom needs a filter: pass host, src, dst or port. An unfiltered flow query is a "
            "whole-segment dump, so fathom will not send one."
        )
    params = {"hours": hours, "limit": limit}
    if host:
        params["host"] = host
    if src:
        params["src"] = src
    if dst:
        params["dst"] = dst
    if port:
        params["port"] = int(port)
    try:
        payload = client.flows(**params)
    except client.WeirvernError as exc:
        return _fail(exc)

    rows = payload.get("flows") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return (
            "The console answered in a shape fathom does not understand (no 'flows' list). "
            "Treat this as no answer rather than an empty one."
        )
    scope = " ".join(part for part in (
        f"host {host}" if host else "",
        f"src {src}" if src else "",
        f"dst {dst}" if dst else "",
        f"port {port}" if port else "",
    ) if part)
    header = f"Flows for {scope} in the last {hours}h ({len(rows)} returned):"
    if not rows:
        return header + "\n  (no flow matched those filters in the window)"

    display = []
    for row in rows[: max(1, limit)]:
        attrs = _attrs(row)
        display.append({
            "ts": _fmt_ms(row.get("ts_ms")),
            "src": f"{row.get('src_addr')}:{row.get('src_port')}",
            "dst": f"{row.get('dst_addr')}:{row.get('dst_port')}",
            "proto": row.get("proto"),
            "app": row.get("app_proto"),
            "bytes": row.get("bytes"),
            "packets": row.get("packets"),
            "state": attrs.get("conn_state"),
        })
    return header + "\n" + _rows(display, ("ts", "src", "dst", "proto", "app", "bytes", "packets", "state"), limit)


@mcp.tool()
def get_host(addr: str) -> str:
    """Show what is known about one host: role, assets, traffic, peers, ports, DNS, signatures, episodes.

    Use this when asked to look at a specific address, or to decide whether
    something is normal for that host. This is the conversation-level view. For
    the evidence behind one specific episode, use get_episode_evidence.

    Args:
        addr: the address to describe.

    Returns:
        The host's declared role and assets (with CVE exposure), 24h traffic,
        top peers, ports and DNS names, signature evidence and recent episodes,
        or a sentence explaining why the read failed.
    """
    try:
        detail = client.host(addr)
    except client.WeirvernError as exc:
        return _fail(exc)

    if not isinstance(detail, dict):
        return _summary(detail)
    parts = [f"Host {addr}:", f"  role: {detail.get('role') or 'unknown (not declared)'}"]

    traffic = detail.get("traffic_24h") if isinstance(detail.get("traffic_24h"), dict) else {}
    if traffic:
        parts.append(
            "  traffic (24h): flows out {0} in {1}, bytes out {2} in {3}, dns events {4}, last seen {5}".format(
                traffic.get("flows_out"), traffic.get("flows_in"), traffic.get("bytes_out"),
                traffic.get("bytes_in"), traffic.get("dns_events"), _fmt_ms(traffic.get("last_seen_ms")),
            )
        )

    assets = [a for a in (detail.get("assets") or []) if isinstance(a, dict)]
    if assets:
        parts.append("  declared assets:")
        rows = [
            {"product": a.get("product"), "version": a.get("version"),
             "exposure": ", ".join(str(x.get("cve")) for x in (a.get("exposure") or []) if isinstance(x, dict)) or "-"}
            for a in assets
        ]
        parts.append(_rows(rows, ("product", "version", "exposure"), 10))
    else:
        parts.append("  declared assets: none")

    parts.append("  top peers:")
    parts.append(_rows(detail.get("top_peers"), ("peer", "flows_out", "flows_in", "bytes_out", "bytes_in"), 8))
    parts.append("  top ports:")
    parts.append(_rows(detail.get("top_ports"), ("port", "flows", "bytes"), 8))
    parts.append("  top DNS names:")
    parts.append(_rows(detail.get("top_dns"), ("query", "hits"), 8, wide=("query",)))

    signatures = [s for s in (detail.get("signatures") or []) if isinstance(s, dict)]
    if signatures:
        parts.append("  signature evidence:")
        parts.append(_rows(signatures, ("sid", "signature", "category", "alerts"), 5, wide=("signature",)))

    episodes = [e for e in (detail.get("episodes") or []) if isinstance(e, dict)]
    if episodes:
        parts.append("  recent episodes:")
        rows = [
            {"id": e.get("id"), "window": _fmt_ms(e.get("window_start_ms")), "severity": e.get("severity"),
             "status": e.get("status"), "detector": e.get("detector")}
            for e in episodes
        ]
        parts.append(_rows(rows, ("id", "window", "severity", "status", "detector"), 8))
    else:
        parts.append("  recent episodes: none")
    return "\n".join(parts)


@mcp.tool()
def query_zeek(log: str = "dns", host: str = "", hours: int = 24, limit: int = 25) -> str:
    """Read one canonical event log: conn (flows), dns, ssl (tls), http, notice or signature.

    Use this when a flow alone is not enough: dns to triage beaconing, conn for
    connection records, ssl for TLS server names and JA4 client fingerprints,
    http for requests, signature for Suricata EVE alerts. Weirvern OS stores
    normalized canonical events (with their attrs), not raw Zeek TSV.

    Args:
        log: the log name: conn, dns, ssl, http, notice or signature.
        host: optional address; matches events where it is source or destination.
        hours: how far back to read, 1 to 168.
        limit: how many entries to show.

    Returns:
        Entries from that log with the columns that log uses, or a sentence
        explaining why the read failed.
    """
    params = {"hours": hours, "limit": limit}
    if host:
        params["host"] = host
    try:
        payload = client.zeek_log(log, **params)
    except client.WeirvernError as exc:
        return _fail(exc)

    events = payload.get("events") if isinstance(payload, dict) else None
    if not isinstance(events, list):
        return (
            "The console answered in a shape fathom does not understand (no 'events' list). "
            "Treat this as no answer rather than an empty one."
        )
    kind = payload.get("kind") or log
    header = f"Zeek {log} log ({kind} events), last {hours}h" + (f", host {host}" if host else "") + f" ({len(events)} returned):"
    if not events:
        return header + "\n  (nothing matched in this window)"

    columns = {
        "flow": ("ts", "src", "dst", "sport", "dport", "proto", "app", "bytes", "state"),
        "dns": ("ts", "src", "query", "qtype", "rcode"),
        "tls": ("ts", "src", "dst", "sni", "ja4", "version"),
        "http": ("ts", "src", "dst", "method", "host", "uri", "status"),
        "notice": ("ts", "src", "dst", "note", "msg"),
        "signature": ("ts", "src", "dst", "sid", "signature", "severity", "action"),
    }
    display = []
    for ev in events[:]:
        if not isinstance(ev, dict):
            continue
        attrs = _attrs(ev)
        display.append({
            "ts": _fmt_ms(ev.get("ts_ms")),
            "src": ev.get("src_addr"),
            "dst": ev.get("dst_addr"),
            "sport": ev.get("src_port"),
            "dport": ev.get("dst_port"),
            "proto": ev.get("proto"),
            "app": ev.get("app_proto"),
            "bytes": ev.get("bytes"),
            "state": attrs.get("conn_state"),
            "query": attrs.get("query"),
            "qtype": attrs.get("qtype_name"),
            "rcode": attrs.get("rcode_name"),
            "sni": attrs.get("server_name"),
            "ja4": attrs.get("ja4"),
            "version": attrs.get("version"),
            "method": attrs.get("method"),
            "host": attrs.get("host"),
            "uri": attrs.get("uri"),
            "status": attrs.get("status_code"),
            "note": attrs.get("note"),
            "msg": attrs.get("msg"),
            "sid": attrs.get("sid"),
            "signature": attrs.get("signature"),
            "severity": attrs.get("severity"),
            "action": attrs.get("action"),
        })
    cols = columns.get(kind) or columns["flow"]
    return header + "\n" + _rows(display, cols, limit, wide=("signature", "uri", "query", "msg", "sni"))


@mcp.tool()
def top_talkers(hours: int = 24, limit: int = 10) -> str:
    """Show the shape of the traffic: loudest sources, destinations, protocol mix, busiest ports.

    Use this to orient before a hunt, or when asked what the segment was doing.
    Weirvern OS ingests Zeek flow events (no NetFlow), so these are flow-event
    aggregates over the window.

    Args:
        hours: how far back to summarise, 1 to 168.
        limit: how many entries per section.

    Returns:
        The top sources and destinations, protocol mix, ports and event-kind mix,
        or a sentence explaining why the read failed.
    """
    try:
        payload = client.top_talkers(hours=hours, limit=limit)
    except client.WeirvernError as exc:
        return _fail(exc)

    if not isinstance(payload, dict):
        return _summary(payload)
    sections = [
        ("top_sources", "top sources by bytes", ("host", "flows", "bytes", "packets")),
        ("top_destinations", "top destinations by flows", ("host", "flows", "bytes")),
        ("protocols", "protocols (app_proto)", ("app_proto", "flows", "bytes")),
        ("ports", "busiest destination ports", ("port", "flows", "bytes")),
        ("event_kinds", "event kinds", ("kind", "events")),
    ]
    parts = [f"Traffic shape over the last {hours}h:"]
    for key, title, cols in sections:
        rows = payload.get(key)
        if isinstance(rows, list) and rows:
            parts.append(f"{title}:")
            parts.append(_rows(rows, cols, limit))
    if len(parts) == 1:
        parts.append("  (no traffic summary returned for this window)")
    return "\n".join(parts)


@mcp.tool()
def dns_names(hours: int = 24, limit: int = 25, host: str = "") -> str:
    """List the DNS names hosts resolved recently, for command and control triage.

    Use this when hunting for beaconing, or when asked what a host was looking
    up. Names matter because an address can be reassigned but a registration
    belongs to somebody.

    Args:
        hours: how far back to look, 1 to 168.
        limit: how many queries to show.
        host: optional source address to filter on.

    Returns:
        One line per query with time, client, name, type and rcode, or a
        sentence explaining why the read failed.
    """
    params = {"hours": hours, "limit": limit}
    if host:
        params["host"] = host
    try:
        payload = client.dns(**params)
    except client.WeirvernError as exc:
        return _fail(exc)

    queries = payload.get("queries") if isinstance(payload, dict) else None
    if not isinstance(queries, list):
        return (
            "The console answered in a shape fathom does not understand (no 'queries' list). "
            "Treat this as no answer rather than an empty one."
        )
    header = f"Names resolved in the last {hours}h" + (f" by {host}" if host else "") + f" ({len(queries)} returned):"
    if not queries:
        return header + "\n  (no DNS query matched in this window)"
    display = [
        {"ts": _fmt_ms(q.get("ts_ms")), "client": q.get("src_addr"), "query": q.get("query"),
         "qtype": q.get("qtype"), "rcode": q.get("rcode")}
        for q in queries if isinstance(q, dict)
    ]
    return header + "\n" + _rows(display, ("ts", "client", "query", "qtype", "rcode"), limit, wide=("query",))


@mcp.tool()
def alert_audit(hours: int = 24, limit: int = 25) -> str:
    """Read the pipeline's self-audit: is what watches the network healthy, and what did operators do.

    Use this when asked whether the deployment is healthy, whether a sensor has
    gone quiet, whether detectors are contributing, whether a calibration is held,
    or why an episode might be missing. It answers "is the thing that watches the
    network working", which is a different question from what the detectors found.

    Args:
        hours: how far back to read (audit entries are the most recent `limit`).
        limit: how many audit entries and rows to show.

    Returns:
        Sensor state, detector health and faults, calibration snapshot, signature
        feed freshness, audit chain verification and recent audit entries, or a
        sentence explaining why the read failed.
    """
    try:
        now = client.now()
        sensor_payload = client.sensors()
        models = client.models()
        audit_payload = client.audit(limit=limit)
        verify = client.audit_verify()
    except client.WeirvernError as exc:
        return _fail(exc)

    parts = [f"Pipeline audit for the last {hours}h:"]
    if isinstance(now, dict):
        sensors_summary = now.get("sensors") if isinstance(now.get("sensors"), dict) else {}
        parts.append(
            f"  fleet: {sensors_summary.get('online')}/{sensors_summary.get('total')} sensors online, "
            f"{sensors_summary.get('armed')} armed"
        )

    sensors = sensor_payload.get("sensors") if isinstance(sensor_payload, dict) else None
    if isinstance(sensors, list) and sensors:
        parts.append("sensors:")
        rows = []
        for sensor in sensors:
            if not isinstance(sensor, dict):
                continue
            status = sensor.get("status") if isinstance(sensor.get("status"), dict) else {}
            drift = sensor.get("drift") or []
            rows.append({
                "sensor": sensor.get("sensor_id") or sensor.get("name"),
                "state": "online" if sensor.get("online") else "OFFLINE",
                "version": status.get("version") or "-",
                "drift": len(drift) if isinstance(drift, list) else 0,
                "last_seen": _fmt_ms(sensor.get("last_seen_ms")),
                "error": status.get("last_error") or "-",
            })
        parts.append(_rows(rows, ("sensor", "state", "version", "drift", "last_seen", "error"), limit,
                           wide=("error",)))
    else:
        parts.append("sensors: none enrolled or no sensor answered")

    if isinstance(models, dict):
        detectors = models.get("detectors") if isinstance(models.get("detectors"), list) else []
        faults = models.get("faults")
        parts.append(f"detectors: {faults} fault(s) of {len(detectors)} detectors in 24h")
        rows = [
            {"detector": d.get("detector"), "status": d.get("status"), "calibration": d.get("calibration"),
             "anomalies_24h": d.get("anomalies_24h"), "rows_24h": d.get("rows_24h")}
            for d in detectors if isinstance(d, dict)
        ]
        parts.append(_rows(rows, ("detector", "status", "calibration", "anomalies_24h", "rows_24h"), limit))

        calibrations = models.get("calibrations") if isinstance(models.get("calibrations"), list) else []
        now_ms = models.get("now_ms") or 0
        calibrated = sum(1 for c in calibrations if isinstance(c, dict) and c.get("status") == "calibrated")
        held = sum(1 for c in calibrations if isinstance(c, dict) and c.get("status") == "held")
        parts.append(f"calibration strata: {calibrated} calibrated, {held} held (held = history under 100 windows, cannot alert)")
        if calibrations:
            rows = []
            for c in calibrations:
                if not isinstance(c, dict):
                    continue
                far = c.get("far")
                rows.append({
                    "detector": c.get("detector"),
                    "stratum": c.get("stratum"),
                    "status": c.get("status"),
                    "n": c.get("n"),
                    "far": "-" if far is None or float(far) < 0 else f"{float(far) * 100:.2f}%",
                    "age": _age_ms(c.get("last_computed_ms"), now_ms) if c.get("last_computed_ms") else "-",
                })
            parts.append(_rows(rows, ("detector", "stratum", "status", "n", "far", "age"), limit))

        feeds = models.get("signature_feeds") if isinstance(models.get("signature_feeds"), list) else []
        if feeds:
            parts.append("signature feeds (Suricata EVE):")
            rows = []
            for feed in feeds:
                if not isinstance(feed, dict):
                    continue
                fresh = bool(now_ms) and (int(now_ms) - int(feed.get("last_ts_ms") or 0)) <= 15 * 60 * 1000
                rows.append({
                    "sensor": feed.get("sensor_id"),
                    "alerts": feed.get("alerts"),
                    "last": _fmt_ms(feed.get("last_ts_ms")),
                    "feed": "fresh" if fresh else "stale",
                })
            parts.append(_rows(rows, ("sensor", "alerts", "last", "feed"), limit))
        else:
            parts.append("signature feeds: none (no Suricata alert in 24h)")

    if isinstance(verify, dict):
        if verify.get("ok"):
            parts.append(f"audit chain: ok ({verify.get('entries')} entries)")
        else:
            parts.append(f"audit chain: BROKEN at entry {verify.get('broken_at')} ({verify.get('entries')} entries)")

    entries = audit_payload.get("audit") if isinstance(audit_payload, dict) else None
    if isinstance(entries, list) and entries:
        parts.append("recent audit:")
        rows = [
            {"ts": _fmt_ms(e.get("ts_ms")), "actor": e.get("actor"), "action": e.get("action"),
             "target": e.get("target"), "reason": e.get("reason")}
            for e in entries[: max(1, limit)] if isinstance(e, dict)
        ]
        parts.append(_rows(rows, ("ts", "actor", "action", "target", "reason"), limit, wide=("reason",)))
    else:
        parts.append("recent audit: none")

    if isinstance(now, dict):
        episodes = now.get("episodes") if isinstance(now.get("episodes"), dict) else {}
        policies = now.get("policies") if isinstance(now.get("policies"), dict) else {}
        analyzer = now.get("analyzer") if isinstance(now.get("analyzer"), dict) else {}
        parts.append(
            f"episodes: {episodes.get('open')} open of {episodes.get('total')} · "
            f"policies: {policies.get('enabled')} enabled of {policies.get('total')} "
            f"(revision {policies.get('revision') or '-'}) · "
            f"analyzer last run {_fmt_ms(analyzer.get('last_run_ms'))} · "
            f"ClickHouse {'ok' if now.get('clickhouse') else 'unreachable'} · "
            f"hub {now.get('version')}+{now.get('commit')}"
        )
        if policies.get("compile_error"):
            parts.append(f"  POLICY COMPILE ERROR: {policies['compile_error']}")
    return "\n".join(parts)


@mcp.tool()
def propose_block(host: str, reason: str, evidence: str = "", ttl_minutes: int = 0) -> str:
    """Propose blocking a host. THIS DOES NOT BLOCK ANYTHING on its own.

    Use this when the evidence points at a host that should be blocked, and say why. The
    proposal is recorded with your reason and evidence, and an operator decides in the console:
    approval creates the block rule. Nothing is blocked until a person approves. That is
    deliberate, and it is why this tool exists at all in a server that is otherwise read-only.

    Needs an admin token; a viewer token is refused (403).

    Be specific and honest in `reason`. An unexplained proposal cannot be reviewed, so it will
    be rejected, and a proposal that misstates what was seen is worse than none.

    Args:
        host: the IPv4 address or CIDR to block, for example 192.0.2.10.
        reason: why, in the words you would use to defend it to the operator.
        evidence: what pointed at it, for example an episode id or an event summary.
        ttl_minutes: how long the block should last after approval. 0 means no expiry.

    Returns:
        A sentence confirming the proposal and its id, or a sentence explaining why it was
        refused. A refusal names what was wrong, so it can be corrected and retried.
    """
    try:
        payload = client.propose_block(host, reason, evidence=evidence, ttl_minutes=ttl_minutes)
    except client.WeirvernError as exc:
        return _proposal_fail(exc)

    prop = payload.get("proposal") if isinstance(payload, dict) else None
    if not isinstance(prop, dict):
        return _summary(payload)

    ttl = prop.get("ttl_minutes")
    return (
        f"Proposed blocking {prop.get('host') or host} (id {prop.get('id') or '?'}). "
        "NOTHING IS BLOCKED YET: an operator must approve it in the console, and approval "
        "creates the block rule. Duration: "
        + ("indefinite" if not ttl else f"{ttl} min")
        + f". Requested by {prop.get('requested_by') or 'this token'}."
    )


# THE ENTRY POINT GOES LAST, and this is not style. `mcp.run()` blocks forever serving stdio, so any
# `@mcp.tool()` written after it never executes and its tool is never registered.
if __name__ == "__main__":
    client._log("fathom MCP server starting on stdio")
    mcp.run()
