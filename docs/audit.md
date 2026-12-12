# Audit log (#11)

One JSON line per tool call, so an MSSP can answer "who or what ran which tool or skill, against which
ADOM, with what outcome" without ever logging customer data or secrets. Off by default; with it off
every output is unchanged, byte for byte.

## Switching it on

| Setting | Default | Meaning |
|---|---|---|
| `FAZ_AUDIT_LOG` | unset (off) | `stderr`, `stdout` or a file path. `stdout` is refused under stdio (it is the protocol channel); use `stderr` or a file there. |
| `FAZ_AUDIT_LOG_MAX_BYTES` | `10485760` | A file rotates at this size (at least 4096). |
| `FAZ_AUDIT_LOG_BACKUPS` | `5` | Rotated files kept (`audit.jsonl.1` ... `.N`, 1 to 100); the oldest is deleted. Disk use is bounded by `(backups + 1) x max_bytes`. |
| `FAZ_AUDIT_IDENTITY_HEADER` | unset | HTTP header a gateway sets to the caller's identity, e.g. `X-Forwarded-User`. |
| `FAZ_AUDIT_TRUST_IDENTITY_HEADER` | `false` | Record the identity header as trust `gateway`. Asserts a gateway strips any client-supplied copy of it and sets it itself. Needs `FAZ_AUDIT_IDENTITY_HEADER`. |
| `FAZ_AUDIT_REQUIRED_FOR_WRITES` | `false` | Refuse a write whose intent record cannot be written. Needs `FAZ_AUDIT_LOG`. |

Settings are validated at start. Files are created owner-only (`0600`). Lines are written by a single
background thread, off the event loop, in order and whole; queued lines are flushed at exit.

## Where it sits

`audit.py` wraps `mcp.tool` as the outermost layer (installed before the result cap). Every registered
tool is one call: full-mode tools, `fortianalyzer_execute_advanced_tool`, `fortianalyzer_read`,
`fortianalyzer_write`, `fortianalyzer_skill`, and the skill operations of the dispatch catalogue. A tool,
skill or fan-out child run from inside another call finds the call's record open and runs bare, so there
is exactly one record per outermost call and a fan-out is one parent record, never one per ADOM. The
write policy, the ADOM scope and `run_skill` add what they decided to that record.

## Fields

| Field | Meaning |
|---|---|
| `audit_id` | uuid4, unique per call. Same value on the `intent` and `final` record of one write. |
| `schema`, `phase` | Record schema (1). `phase` is `final` (always one per call) or `intent` (a write about to be applied). |
| `ts` | Aware UTC time, ISO-8601 with milliseconds (`+00:00`). |
| `server_version`, `transport`, `mode` | Server version; `stdio`, `http` or `unknown`; `full`, `dynamic` or `dispatch`. |
| `tool` | Served tool name (`fortianalyzer_read`). `skill_id` / `operation`: the skill or catalogue operation it ran, only when it is a real catalogue name (a name that is not one is caller text and is recorded as null). |
| `effect` | `read`, `create`, `update` or `destructive` (from the write policy category of what ran). |
| `caller` | `{principal, claimed_identity, identity_trust}`; see Identity trust. |
| `adom` | The ADOM the call used (its argument, else the default), a plain name or `<invalid>`; null for a fan-out or a tool with none. |
| `fanout` | For `adoms`: `mode`, `requested`/`permitted`/`refused`/`succeeded`/`failed`/`skipped` lists and `*_count` counts, `excluded_by_policy`, and `child_outcomes` (counts by `ok`, `partial` or the child's error code). No data. |
| `outcome`, `code` | `ok`, `partial`, `refused`, `overflow` or `error`; `code` is the stable error code (`ADOM_NOT_ALLOWED`, `OP_NOT_ALLOWED`, `GATE_DECLINED`, `GATE_UNSUPPORTED`, `RESULT_TOO_LARGE`, `AUDIT_UNAVAILABLE`, `validation_error`, ...), `result_omitted` for an applied write whose result was over the cap, an exception class name when a call raised, `cancelled`, or `unspecified` when a result carried no code that looks like one. |
| `write` | For writes: a list of `{tool, decision (allow/gate/deny), source, phase (refused/preview/apply), gate (confirmed/declined/unsupported/audit_unavailable/null)}`. |
| `intent_recorded` | True when an intent record preceded the apply. |
| `duration_ms`, `queries_used` | Wall time; the skill's `queries_used` when its result reports one (0 is kept as 0). |
| `result_bytes`, `cap_applied`, `attempted_bytes` | Size of what the caller received; whether the result cap replaced the result; the size the cap saw. |
| `args`, `params` | Argument summary (next section). `args` are the tool's own arguments; `params` the `parameters` / `params` dict of a dispatcher, filtered by the names the resolved operation has. |

## Identity trust

Three values describe the caller, and only one is verified.

* `principal` is set by the server and cannot be claimed: `token:configured` when the request carried the
  bearer token this server accepts (`MCP_AUTH_TOKEN`), or `none` when it was not authenticated (stdio,
  `MCP_ALLOW_NO_AUTH=true`, `/health`, a rejected token). The server accepts exactly one token, so no
  value is derived from it: a hash of a credential in a log would let anyone who can read the log test
  guesses offline. It proves "someone with the token", not which person. The server logs a warning at
  start when `MCP_AUTH_TOKEN` is shorter than 24 characters; use a long random token
  (`openssl rand -hex 32`).
* `claimed_identity` is the value of `FAZ_AUDIT_IDENTITY_HEADER`, or null. A client can set any header, so
  it is a claim. It is reduced to printable ASCII, 128 characters (control characters, newlines and
  non-ASCII become `?`), so it cannot split or forge a line.
* `identity_trust` is `unverified` (default), `gateway` or `none` (no claim). `gateway` is recorded only
  when the operator sets `FAZ_AUDIT_TRUST_IDENTITY_HEADER=true`, which asserts that a gateway in front of
  the server strips any client-supplied copy of the header and sets it itself. If the server is reachable
  without that gateway, leave it off and treat the claim as unverified. No shared-secret check on the
  header is built.

Under stdio there is no transport identity: `principal` is `none` and no claim exists.

## What is never logged

Results. Filters, queries and any free text. Any string argument value. Tokens, passwords, API keys,
session ids. Exception messages and error messages (only the class name or the code is kept). The
permitted ADOM list. Unknown or caller-chosen parameter names.

Argument rule, default deny (`audit.summarise`): for each argument that is present (not null) and is a
parameter the operation really has, the record keeps its name and one of

* a boolean, as is;
* a number, only for the budget-like names in `audit.NUMERIC_ALLOWLIST` (`limit`, `offset`, `top_n`,
  `query_budget`, `timeout`, `last_hours`, ...); identifiers such as `tid`, `epid`, `euid`, ports and
  policy ids are not written;
* for `time_range`, a relative window (`7-day`) or the word `custom`;
* for any other string, its length only (no value, no hash);
* for a list or dict, its size.

Names outside the operation's parameters are only counted (`unknown_names`). With masking on, nothing
changes: the audit sees what the client sent and writes none of it.

Privacy note: ADOM names are internal identifiers and are recorded in the clear, because an audit trail
has to say which tenant was touched. Treat the file as confidential, keep it owner-only, and do not ship
it to a system customers can read. The identity claim may be a person's email.

## Where `audit_id` appears

With auditing on, every dict response carries a top-level `audit_id`: successes, the structured error
envelope, refusals, previews and the `result_omitted` marker of an applied write. If the record could
not be written the response also carries `audit_status: "unavailable"`: the id then has no line behind it.
A fan-out result keeps its `audit.status` (`recorded` means handed to the call's record). Off: no
`audit_id`, no `audit_status`, nothing else differs.

To trace a call: take `audit_id` from the response (or its error) and search the log for it:

    grep '"audit_id":"<id>"' audit.jsonl*        # or: jq 'select(.audit_id=="<id>")' audit.jsonl

A write shows two lines with that id: `intent` first, `final` after.

## Writes and failure behaviour

A write is audited after the policy decided and any confirmation was given, immediately before it runs:
the `intent` record is written first, then the write, then the `final` record. A preview, a denial, a
declined or unsupported confirmation and a read write one `final` record.

* A failing sink never breaks a read or a write by default: the call goes on, `audit_status:
  "unavailable"` is added to the response, a warning is logged at most once a minute (the exception
  class and a count, never its text), and the `audit_unavailable` counter rises (shown by the
  `health://status` resource while auditing is on).
* With `FAZ_AUDIT_REQUIRED_FOR_WRITES=true` a write whose `intent` record cannot be written is refused
  before it runs with `AUDIT_UNAVAILABLE`, nothing sent. A write outside any audited call is refused too.
  The `final` record of a write that already ran cannot undo it: if that line fails the response says so.

## Example

    {"audit_id":"6f1c...","schema":1,"phase":"final","ts":"2026-12-12T09:14:03.221+00:00","server_version":"2.22.0","transport":"http","mode":"dispatch","tool":"fortianalyzer_read","skill_id":null,"operation":"fortianalyzer_get_alerts","effect":"read","caller":{"principal":"token:configured","claimed_identity":"alice@msp.example","identity_trust":"unverified"},"adom":"acme","fanout":null,"args":{"names":["parameters","tool_name"],"numbers":{},"flags":{},"windows":{},"string_lengths":{"tool_name":25},"collections":{"parameters":3}},"params":{"names":["adom","limit","time_range"],"numbers":{"limit":50},"flags":{},"windows":{"time_range":"7-day"},"string_lengths":{"adom":4},"collections":{},"unknown_names":0},"write":null,"outcome":"ok","code":null,"intent_recorded":false,"queries_used":null,"result_bytes":4120,"cap_applied":false,"attempted_bytes":null,"duration_ms":412}

## Retention

The server keeps `backups + 1` files and deletes the oldest; it does not ship or archive. Set the size and
backup count for the retention you need, or collect the file with your log shipper (the lines are
self-contained JSON, one per line) and keep it under your own policy for as long as incident forensics
and contracts require. Forwarding to syslog is not built (use the shipper).

## Not covered

Calls that fail before the tool runs (an unknown tool name, arguments the SDK rejects against the tool's
schema, an invalid MCP request) never reach the wrapper and are not recorded. A tool that raises is
recorded (`outcome: error`, the exception class as `code`), but the SDK builds that error reply, so it
carries no `audit_id`; find it by time and tool. The caller identity is only the principal fingerprint and an unverified (or gateway-asserted) header
claim; the header is read in the HTTP middleware and reaches the tool call through the request context. The record
is a log, not tamper-evident storage.
