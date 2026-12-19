---
name: threat-hunt
description: Investigate a corroborated episode and decide what it means.
---

# Threat hunt

Turns a detector decision into a conclusion that can survive being read by someone else. The method
is: read the corroborated episode, open its evidence chain, identify the host and its declared role,
pivot on its actual traffic, compare it against the host's role and history, then state what the
evidence supports and what it does not.

One rule governs the whole thing. A score is a model output, not a finding. The finding is the
traffic and the evidence chain, so nothing is concluded until both have been read.

## When to use

- An episode needs triage (`list_episodes`).
- Someone asks whether a host is compromised or what it talked to (`get_host`, `hunt_flows`,
  `query_zeek`, `dns_names`).
- Someone asks whether the detection pipeline itself is healthy (`alert_audit`).

## Procedure

1. **Start from the episode.** `list_episodes(hours=24)` (widen to 168 if the question is about a
   specific moment). Note: host, window, severity, detector, score vs threshold, and the contributing
   families. A block that says "one family only, corroborated by nothing else" is a weaker claim than
   two or more families — say so in your conclusion.
2. **Open the chain.** `get_episode_evidence(episode_id)`. Read every family row: which are
   `ANOMALOUS`, which are evidence, each row's calibration status (`deterministic` for rules,
   `calibrated` with n for the statistical detector, `held` = under 100 windows so it cannot alert).
   Read the role, the exposure, the playbook steps, the signature evidence and the reviews.
3. **Check the raw rows if needed.** `list_detections(hours, detector=...)` shows the detector's own
   decisions including non-anomalous evidence rows. A `held` detector row is not a missed detection;
   it is a stratum without enough history.
4. **Describe the host.** `get_host(addr)`: declared role, declared assets and CVE exposure, 24h
   traffic, peers, ports, DNS names, signature evidence, recent episodes. A host with role `unknown`
   was not judged by the role-aware rules — say that instead of calling it benign.
5. **Follow the traffic.** `hunt_flows(host=addr)` (or `src=`, `dst=`, `port=`; an unfiltered call is
   refused). `query_zeek("dns", host=addr)` for beaconing; `query_zeek("ssl", host=addr)` for TLS
   server names and JA4 client fingerprints; `query_zeek("http", ...)`, `query_zeek("notice", ...)`,
   `query_zeek("signature", ...)`.
6. **Check the pipeline before blaming the network.** `alert_audit()`: sensor online/armed/drift,
   detector health and faults (`no-data` or `zero-contributing`), calibration strata (calibrated vs
   held), signature feed freshness, audit chain, recent operator actions, policy compile errors.
   If a needed detector is faulted or a feed is stale, that is a measurement gap, not a quiet network.
7. **State the conclusion.** What the evidence supports, what it does not, and what would settle it.
   Quote episodes, families, windows and calibration; do not turn a score into a probability.

## Proposing a block

Only when the evidence justifies it, call `propose_block(host, reason, evidence, ttl_minutes)` with an
admin token. Explain in `reason`, in the words you would use to defend it: what corroborated, on which
host, in which window, with which families and any exposure or signature evidence. **Nothing is
blocked by the call**: the proposal is pending until an operator approves it in the console. A viewer
token is refused with 403 — do not retry with guesses; report that an admin token is needed.

## What not to do

- Do not call a host malicious because one detector scored high; corroborated families, exposure and
  traffic shape are the evidence.
- Do not treat `held` as clean, `no-data` as calm, or an empty episode list as proof of a quiet
  segment — check `alert_audit` first.
- Do not hide a failed read; report the sentence the tool returned.
