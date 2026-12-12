# Offline testing kit

The suite runs with no appliance, no env file and no network. Pieces, in order of use:

- `tests/estate.py` and the `estate_faz` fixture: a deterministic synthetic estate
  (ADOMs `acme` and `globex`, a before and an after window, a config-change event, a
  scanner, a CDN-like address, a logging gap on FGT-ACME-02, IPS and AV rows) and
  `EstateFaz`, a fake client that answers log search, FortiView (top-sources,
  top-destinations, top-applications, policy-line, policy-hits, top-countries, top-threats), logfiles state, logstats, device,
  ADOM and report calls. `field==value` filters (also one parenthesised `or` group, which is what `in` compiles to) and `start|end` windows are honoured; `estate_faz.rows` can be replaced to build a scenario per test (see `tests/test_skill_compare_windows.py`);
  every call is kept in `estate_faz.calls`. Documentation address space only. Use it
  for comparison, coverage and enrichment tests instead of ad hoc dicts. `tests/test_skill_posture_health.py` subclasses `EstateFaz` (`PostureFaz`) to add per-test dvmdb records, HA and IOC replies and a failing-call switch, and patches `posture._utcnow` for a fixed clock. `tests/test_skill_posture_security.py` does the same (`SecFaz`: `get_logfields` and a failing-call switch, rows per test, `posture_security._utcnow` patched). `tests/test_skill_abuse_candidates.py` (`AbuseFaz`) builds its scenario from the estate itself: `public_estate()` rewrites the documentation-space scanner and CDN addresses to ordinary public test addresses (the skill treats documentation ranges as non-public, so the raw estate scanner is `excluded` reason `non_public`), then adds a multi-port scanner, a one-off noisy CDN address, a persistent monitor and a single-port UDP source; the CDN is supplied through the `FAZ_ABUSE_CDN_RANGES` setting and the monitor through `FAZ_ABUSE_ALLOWLIST`. `tests/test_abuse_export.py` reuses that scenario (importing its `faz` fixture) for the `export` option: the CLI lint is a regex over the constructs the exporter emits, the fake client is asserted to have made read calls only, and masking is exercised through `OutputMasker` with `MASKING_ENABLED` and `FAZ_EXPORT_UNMASKED` patched. The shared fixture is untouched except for additive VPN event rows (`vpn_rows()` in `tests/estate.py`: a flapping site-to-site tunnel, a tunnel that goes down with phase 1 errors, a healthy one, an ADVPN shortcut, dial-up users with a failure spike, an SSL-VPN login, and a flap-looking tunnel on FGT-ACME-02 inside its logging gap). `tests/test_skill_vpn_health.py` (`VpnFaz`: `get_logfields`, a failing-call switch, unreadable row times) runs `vpn_health` over them; the field names and values in those rows are unconfirmed (`docs/probes/2026-12-vpn-event-fields-PLAN.md`). `tests/test_skill_auth_anomalies.py` (`AuthFaz`: coherent filtering of row pages and totals, a failing-call switch, unreadable row times, dropped or short totals) runs `auth_anomalies` over `auth_rows()` in `tests/estate.py` (a spray followed by a success, a half-open IKE scan, EAP failures, SSL web and tunnel failures, a below-threshold source, country history, a concurrent session and admin logins); those field names and values are likewise unconfirmed, and the tests rewrite the estate's documentation-space sources to ordinary public test addresses where eligibility matters.
- `tests/test_adom_scope.py` (#18): the ADOM policy over `estate_faz`'s two ADOMs. `scope(allowed=..., denied=...)` sets the policy; `wire_client` is the real `FortiAnalyzerClient` whose wire records every request that gets past the policy and fails it, so a refusal test asserts `sent == []`; `docs/adom-scoping.md` is checked against the served tool list.
- `tests/test_fanout.py` (#22): fan-out over three ADOMs. `tests/estate.py` gains `EXTRA_ADOM` (`initech`), `extra_rows()` and `Estate3Faz` additively (`DEVICES`, `ADOMS` and `ROWS` still describe two ADOMs, so no existing test changes); the `faz` fixture there puts `initech`'s devices in `DEVICES` for one test, counts the logsearch slots in flight and can hang one ADOM's searches. `stub(skill, fn)` replaces one skill's handler to set a failure, a delay, an `overall` or a result size per ADOM while the fan-out code stays real; `walk_rows` is the every-row-has-`adom` tree walk.
- `wire` fixture (`tests/appliance_wire.py`): HTTP-level answers under the real pyFMG,
  for login, bad-reply and session behaviour.
- `FakeFaz` in `tests/test_log_pagination.py`: tid lifetime, poll progress and paging
  quirks of the real log search. `EstateFaz` does not model these.
- `mock_client` and the `MOCK_*` constants in `tests/conftest.py`: pyFMG-level mocks.
- `write_policy` fixture: the write policy a test sees.

Field names are taken from `src/fortianalyzer_mcp/query/fields.py` and existing tests;
the ones not confirmed on a real appliance are listed in the `tests/estate.py` docstring.
Refresh from the integration suite (scrubbed) when FortiAnalyzer versions change.

## No-network guard

An autouse fixture in `tests/conftest.py` makes `socket.connect`, `connect_ex` and
`getaddrinfo` fail the test with a clear message for any non-loopback address.
Blocking DNS matters: an enrichment client that looks up a hostname (rDNS, a DNS-based
reputation list, an API host) would otherwise leak the query before any connection.
Opt out with `@pytest.mark.allow_network`; `integration` tests are exempt. It covers
the test process only, not subprocesses (the tests that spawn the server do not
connect out).

## Run on Python 3.12 and 3.13 before merging

`requires-python` is `>=3.12` and CI is disabled, so nothing else catches a difference between interpreters (#62: 3.13 dedents docstrings at compile time, 3.12 does not, which changed the served `tools/list` bytes). Run the offline suite on both, with scratch environments outside the repo:

```
export FORTIANALYZER_HOST=ci-dummy.local
UV_PROJECT_ENVIRONMENT=/tmp/venv312 uv run --python 3.12 --all-extras pytest --ignore=tests/integration -m 'not integration' -q -p no:cacheprovider --no-cov
UV_PROJECT_ENVIRONMENT=/tmp/venv313 uv run --python 3.13 --all-extras pytest --ignore=tests/integration -m 'not integration' -q -p no:cacheprovider --no-cov
```

`tests/test_surface_budget.py` also compares the served surface of each profile with `tests/conformance/surface-digest.json` (bytes and sha256, one entry per interpreter, tolerance zero: the entries must be equal). After an intended surface edit, regenerate the entry for each version from the digest the failure message prints. An interpreter with no entry fails with a message to add one.
