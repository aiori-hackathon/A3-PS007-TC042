# PS-007 Implementation and Testing Notes

This document records implementation settings and the limits of the available
validation. It does not publish network-performance claims.

## Evidence status

The repository previously contained a deterministic Python simulation whose
synthetic timestamps were presented as measured latency, detection rates, and
false-positive rates. Those benchmark outputs and the generator have been
removed. The project currently has no retained, reproducible live-run dataset
that supports TPR, FPR, end-to-end detection latency, OpenFlow installation
latency, or packet-suppression percentages.

Unit tests validate code paths using constructed inputs. They are useful
functional checks, but they are not independent network trials and must not be
reported as real-world accuracy or performance measurements.

## Implemented parameters

The values below are configuration values in the source, not measurements:

| Component | Configured behavior |
| --- | --- |
| Mininet topology | One router, one monitor, one OVS bridge, and five client namespaces |
| SLAAC simulation | Temporary-address preferred lifetime is configured to 60 seconds and valid lifetime to 120 seconds; actual kernel timing can vary |
| Pseudonym key | 32 random bytes held in a mutable bytearray |
| Pseudonym output | First eight hexadecimal characters of HMAC-SHA256 (32 bits) |
| Pseudonym epoch | 300 seconds by default |
| Address-binding TTL | 120 seconds by default |
| Hard session TTL | 3600 seconds by default |
| DAD binding allowance | Three accepted bindings per 60-second window by default |
| NS token bucket | Capacity 6; refill 2 tokens/second |
| NA token bucket | Capacity 6; refill 2 tokens/second |
| RS token bucket | Capacity 4; refill 0.5 tokens/second |
| NDP hysteresis | Alert when at least three of the last five packet observations breach the bucket |
| CUSUM settings | Baseline 1.0; slack 0.5; threshold 6.0; samples are code-defined values, not calibrated packet-rate windows |
| NDP target cardinality | More than four unique NS targets in a 10-second window |

These settings are documented in [ps007_topology.py](./ps007_topology.py),
[pseudonym.py](./pseudonym.py), [attribution.py](./attribution.py), and
[detectors.py](./detectors.py). Configuration values should not be described as
measured performance or universally correct RFC thresholds.

## Functional test coverage

Tests in `tests/` cover pseudonym lifecycle and tenant isolation, attribution
and DAD validation, detector logic, monitor packet handling, telemetry
serialization, and optional Mode B ratcheting. Inputs in tests are constructed
in code (including Scapy packets); passing tests show the tested code paths
behave as asserted for those inputs.

Run the tests from `src/`:

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -p 'test_*.py'
```

If Python reports that `tests` is not importable, run the modules directly from
`src/` with `PYTHONPATH=.`. Test output is the only numeric test result to
report, and should include the command and date it was run.

## Live test evidence

For a live Mininet test, retain the input and output artifacts for the same run:

- testbed and software revision;
- attack type and configured traffic parameters;
- benign workload and duration;
- packet capture or injector-side record identifying when traffic began;
- monitor event log;
- OVS flow-table state before and after quarantine;
- monotonic timestamps captured at injection, detection, and confirmed rule
  installation.

The current monitor event timestamps use wall-clock time and do not establish
precise alert-to-flow-installation latency. A quarantine event in `events.jsonl`
alone does not prove that the OpenFlow rule was successfully installed; the
flow table must also be checked. Do not calculate TPR or FPR without labelled
attack and benign trials and their denominators.

## Reporting policy

Until live measurements with the evidence above are collected, report:

- which functional test cases passed;
- which Mininet attack was run and whether the expected alert/event appeared;
- whether the expected drop rule was present in the OVS flow table.

Do not report performance percentages, millisecond latency, zero false-positive
rates, “wire-rate” suppression, or statistical confidence based only on the
current simulation or unit tests. No value should be substituted for an
unmeasured result.
