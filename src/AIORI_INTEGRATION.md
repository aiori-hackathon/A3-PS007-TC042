# AIORI Integration Status

This file replaces an earlier proposal that described unverified AIORI
endpoints, schemas, credentials, and performance values as though they were
implemented. That proposal was not based on an official AIORI integration
contract. Its sample telemetry and numerical results were illustrative, not
observations, and have been removed.

## What is implemented locally

- PS-007 monitors an emulated IPv6 topology and records local events.
- `aiori_connector.py` can normalize supported local events and write them to a
  local JSONL outbox.
- `aiori_live.py` can follow new events while the monitor runs.
- `aiori_mock_server.py` is an offline receiver for local demonstrations.

These are local demonstration components. They do not establish that the node
is registered as an AIORI anchor or that any data has reached AIORI.

## What is not verified or connected

- No official AIORI incident-ingestion schema has been supplied or verified.
- No AIORI REST endpoint, NATS subject, or publication contract is configured.
- No AIORI credential has been supplied.
- The local connector is not integrated into `monitor.py`; run it separately
  when a local outbox demonstration is needed.
- No upstream receipt, central dashboard entry, or AIORI publication has been
  observed.

The JSON produced by the local connector is a **PS-007 local adapter format**,
not an official AIORI schema. It must not be sent to a real AIORI service until
the organizers provide and approve the transport, message schema, identity and
authentication requirements, privacy rules, and response semantics.

## Performance reporting

No measured alert latency, OpenFlow installation latency, dropped-packet rate,
or upstream delivery latency is available. Do not use sample timestamps,
synthetic payload values, or earlier proposal figures as results. See
[`Data and Testing.md`](./Data%20and%20Testing.md) for the evidence and reporting
policy.
