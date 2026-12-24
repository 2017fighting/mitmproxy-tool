---
name: mitm-inspect
description: Reverse-engineer HTTP/HTTPS and WebSocket API workflows from mitmproxy .mitm captures without overflowing LLM context. Use whenever inspecting a .mitm file, scoping traffic hosts, mapping cookie/auth lifecycles, extracting HTML/3DS forms or JS state, tracing dynamic token/field provenance across flows, or reproducing a captured business flow.
---

# mitm-inspect

Use the `mitm-inspect` CLI against `.mitm` **Captures** to reverse-engineer business workflows progressively while staying within compact context budgets. The first command builds a local SQLite **Index**; every subsequent query reads that **Index** directly in milliseconds without importing `mitmproxy`.

Tip: export `MITM_FILE=/path/to/capture.mitm` (or pass `<file.mitm>` positionally / `-f <file.mitm>`). Flow IDs accept `154` or `#154`.

## 5-Step Progressive Reverse-Engineering Playbook

Follow these steps in order. Do not skip ahead to raw payloads before completing the earlier steps.

### 1. Scope traffic (`overview`)

```bash
mitm-inspect overview <file.mitm>
mitm-inspect overview <file.mitm> --host api.example.com,3ds.provider.com
```

- Reads the full Host Summary Table and the **Noise**-filtered, collapsed chronological **Signal** timeline (static assets, telemetry, **Soft-404**s, probes, and polling collapsed; repeated identical method + URL + request-body **Flows** collapse as `×N [#a..#b]` with `[repeat]` and `duplicate_of` in `--json`; failures and retries preserved).
- Use `--exclude-host <h>` to drop background hosts, `--offset`/`--limit` when more than 80 timeline rows exist, `--include-static` when checking static JS bundles, or `--all` to reveal all **Noise** **Flow**s.
- **Done when:** you have the target business hosts, milestone **Flow** `#ID`s, any **Redirect Chain**s, WebSocket connections (`WS(Nf)`), and failed/retried **Flow**s. `overview --json` labels transport ERR Flows (`error_msg`) with a derivable `error_category` (`tcp_reset`, `timeout`, `tls`, `dns`, or `unknown`) and emits `null` for plain HTTP 4xx/5xx responses.
- To enumerate matching calls directly (for example every `/api/payment/*` call or every `ERR` Flow), use `mitm-inspect flows <file.mitm> --url-pattern '/api/payment/' --status ERR`; `--host`, `--method`, `--status`, `--since`/`--until`, `--all`, and `--json` narrow the same Noise-filtered index.

### 2. Map session and auth state (`cookies`)

```bash
mitm-inspect cookies <file.mitm> --host api.example.com
```

- Groups every cookie per host into:
  1. **Server `Set-Cookie`** (sliding-TTL refreshes deduplicated to earliest issuance `#ID` with refresh count and value transitions),
  2. **JS-written** (linked to the originating prior response body/HTML field), and
  3. **Pre-existing / client-generated** (annotated with decoded tags such as `[jwt]`).
- **Cross-host redirect/3DS chains:** use `mitm-inspect cookies <file.mitm> --flow 155..200` (or `--host-chain hostA,hostB`) for a chronological hop view: host, cookies set (`Set-Cookie` or JS-written with origin), cookies sent, `Domain`/`Path`/`SameSite`/`Partitioned` constraints, highlighted cookies carried across hosts, and third-party/`Partitioned` restriction notes. Noise hops are hidden and counted; `--json` returns `mode: "chain"`.
- **Done when:** you know which cookies come from server `Set-Cookie`, which must be copied from prior API/HTML responses, and which are pre-existing browser or WAF state.

### 3. Walk key payloads as Skeletons (`show`)

```bash
mitm-inspect show <file.mitm> <#id>
```

- Inspects each milestone **Flow** within a `~4 KB` default budget (`--max-bytes` to adjust, `--all-headers` to show filtered boilerplate headers).
- Renders smart JSON **Skeleton**s (surfacing tail keys and array discriminator values), caps oversized inline strings (such as embedded HTML), and annotates auto-decoded URL, form, multipart, and `[html-in-json]` payloads.
- Transport ERR **Flow**s (`error_msg`) add an `ERROR DETAIL:` block with the full recorded error string, error category (a generic `connection closed` on an HTTPS Flow whose TCP connected but TLS never established is derived as `tls`), derived `Failure stage:` (`tls_handshake`, `tcp_connect`, `after_tls`, `client_abort`), `Replay state:` (`initial (not replayed)` or `replayed (<mode> replay)`), elapsed time, request/response byte counts, recorded client/server address, TLS version/cipher/subject, ALPN, client/server connection source (`established in this Flow` vs `reused from Flow #N`), and the server connection timeline (TCP/TLS/closed offsets); missing detail is labeled `not recorded in Capture` and exposed as `null` in `--json` `error_detail.failure_stage`. Plain HTTP 4xx/5xx responses are not transport ERR **Flow**s and emit no `ERROR DETAIL` block or error category.
- **Done when:** you have the ordered endpoint sequence, required headers, request/response schemas, and a list of every dynamic parameter needed to reproduce the workflow.

### 4. Lock dynamic parameter Provenance (`trace`)

Prefer flow-anchored locators over raw string search whenever you know which **Flow** consumes the value:

```bash
mitm-inspect trace <file.mitm> <#id> --field <path>
mitm-inspect trace <file.mitm> <#id> --cookie <name>
mitm-inspect trace <file.mitm> <#id> --header <name>
mitm-inspect trace <file.mitm> <#id> --query <name>
mitm-inspect trace <file.mitm> <#id> --all-fields --side req --json
mitm-inspect trace <file.mitm> <raw-value>
```

- **Batch provenance (`--all-fields`):** traces every non-constant leaf of one Flow in a single call — JSON body leaves, request query params, named cookies, and custom headers — and renders a compact table (`LOCATOR | VALUE | ORIGIN | HOP CHAIN`, adding `| ECHO` when later Flows echo client-supplied values) with each leaf's earlier-Flow causal origin + encoding hop chain, or `unproduced` (matching JSON `origin.status`, meaning client-supplied/pre-existing) / prior `static JS`. `origin_label` uses the same `unproduced` wording in text and `--json` output. Later Flows are never reported as causal origins (`origin.status: "unproduced"` with later response matches separated into `ECHO` / JSON `echoes` and `echo_count`). Uses a depth limit and `--max-bytes` budget (default 4096) with hints; `--side` defaults to `req` and `--side resp` excludes request query params. `--json` also enforces `--max-bytes`, truncating leaf values (`value_truncated`), omitting items (`omitted_by_budget`), and setting `truncated: true` with hints when capped.

- **Tracing structured blobs:** passing `--field <blob>` for an encoded structured payload (such as a Base64/Base64url JSON 3DS parameter like `threeDSMethodData`, a JWT, or a URL-encoded JSON string) automatically decodes the blob and traces its inner dynamic fields across encoding boundaries (for example `[b64→json]` → `[b64url→json]`). You can also drill straight into an inner field with dotted syntax (such as `--field threeDSMethodData.threeDSServerTransID`).
- **Container or missing `--field` paths:** `trace --field` traces scalar leaves. If the path is an object/array, the error lists child paths and suggests `body --keys --path <path>`; if the path is absent, the error lists available top-level keys for that side.
- **Reading the report:** check **Origin**, **Transform / Hop Chain**, and **Consumers**.
  - A tag like `[from static JS #N (after #M)]` means no earlier **Signal** response produced the value, so `trace` fell back to a static JS asset (typically a hardcoded frontend API key or config value).
  - Telemetry **Noise** consumers are hidden by default; pass `--all` only if you need to inspect them.
- **Done when:** every dynamic request parameter is traced to an earlier response/WebSocket origin + transform chain, a static JS constant, or confirmed pre-existing/client-generated state.

### 5. Grab surgical samples (`body`, `ws`, `search`)

```bash
# Inspect JSON keys or drill a single element/slice (use --side req for request bodies)
mitm-inspect body <file.mitm> <#id> --keys
mitm-inspect body <file.mitm> <#id> --path .data.ancillaries[0]

# Typed schema tree: exact JSON types, nullability, array-of-object variants with counts,
# required/optional fields per variant, truncated samples, and low-cardinality string enums
mitm-inspect body <file.mitm> <#id> --schema --path .data.ancillaries

# Extract HTML <form>, hidden inputs, JS state, and JS redirects (works on HTML and [html-in-json])
mitm-inspect body <file.mitm> <#id> --html

# Inspect WebSocket frames (collapses repeated heartbeats ×N; decodes text/JSON/SignalR)
mitm-inspect ws <file.mitm> <#id>

# Full-text (FTS5) or regex search across URLs, headers, bodies, WS frames, and decoded artifacts
mitm-inspect search <file.mitm> <pattern> --host api.example.com
```

- `body --schema` (`--path` optional, `--side req|resp`, `--max-bytes`, `--json`) distinguishes `int`/`float`/`bool`/`null`, groups heterogeneous arrays of objects by discriminator or key-set with counts over every array element (no 64-element sampling), marks required/optional fields per variant, surfaces enum candidates for low-cardinality strings, and truncates samples. It downgrades progressively to fit the byte budget and prints next-step hints.
- When a drilled JSON sub-tree still exceeds `--max-bytes`, `body` downgrades to a **Skeleton** and prints the exact next-step command.
- Use `ws --all-frames` only when you need to expand collapsed heartbeat runs, and `search --all` only when searching inside **Noise** (such as static JS bundles).
- **Done when:** you have exact sample payloads and wire formats for every request and parser you need to implement.

### 6. Verify a reproduced client and export fixtures (`diff`, `export`)

```bash
# Compare same-capture Flows (normalizes dynamic values; highlights semantic changes)
mitm-inspect diff <file.mitm> <#id-a> <#id-b> --json
mitm-inspect diff -f <file.mitm> <#id-a> <#id-b> --json  # or MITM_FILE=<file.mitm>

# Compare a reimplemented client Capture against the original Capture
mitm-inspect diff <cap-a.mitm> <#id-a> <cap-b.mitm> <#id-b> \
  --ignore-values sessionId --ignore-values transactionId --mask

# Single-flow export
mitm-inspect export <file.mitm> <#id> --side req -o request.json

# Bulk fixture export: bodies + manifest.json (Flow ID, timestamp offset, method, URL,
# status, content-type, encoding tag, decoded and raw wire sizes, artifact summaries)
mitm-inspect export <file.mitm> --flows 155,156,157,182 --side both --out-dir fixtures/ --json
mitm-inspect export <file.mitm> --host api.example.com --signal --out-dir fixtures/
mitm-inspect export <file.mitm> --url-pattern '/api/payment/' --side resp --out-dir fixtures/
```

- `diff` reports every section separately: **headers**, **cookies**, **query**, and **body**. JSON and form bodies are compared structurally (missing/extra keys, type changes such as `int`→`str`, array length changes, key-order changes), and it flags **encoding-assumption mismatches** such as padded vs unpadded Base64url that decode to the same payload.
- For same-capture diffs (`diff <CAPTURE> <ID_A> <ID_B>`), dynamic values (session/token/ID/timestamp-like fields and long opaque tokens) are classified as dynamic differences; `SEMANTIC CHANGES` highlights status/error changes, non-dynamic value changes, and form fields. Use `--ignore-values FIELD` (repeatable; bare field name, `body.<path>`, `query.<name>`, `cookies.<name>`, `headers.<name>`) to suppress value diffs, and `--mask` bare to auto-mask dynamic fields or `--mask FIELD` for explicit fields. Field deletion/addition is still reported.
- Bulk `export` names files `000155_req.json` / `000155_resp.json` (`.bin` for non-text) and writes `manifest.json`; decoded bodies over `--max-bytes` (default `1000000`) are skipped and recorded in the manifest instead of written unless you raise the cap. `--flows` accepts comma lists or ranges (`155-157`), `--signal` excludes **Noise**, and single-flow `export <CAPTURE> <ID>` keeps working.

## Hard Context-Protection Rules

- **Use `mitm-inspect` instead of writing ad-hoc `.mitm` parsers.** Never write throwaway Python scripts importing `mitmproxy.io.FlowReader` to inspect a **Capture**; `mitm-inspect` already resolves TUN-mode `pretty_host`, decompresses bodies, handles broken encodings, extracts HTML/3DS state, and queries the cached **Index**.
- **Check the Skeleton before touching raw payloads.** Never run `body --raw` on a large or unfamiliar payload; start with `show`, then narrow with `body --keys` or `body --path <expr>`. If you genuinely need full decoded payloads on disk for an external tool, write a single Flow with `mitm-inspect export <file.mitm> <#id> -o <path>` or a fixture set with `mitm-inspect export <file.mitm> --flows ... --side both --out-dir <dir>`.
- **Honor encoding Provenance tags when writing client code.** `mitm-inspect` auto-decodes values for readability and labels them with tags such as `[b64→json]`, `[b64url→json]`, `[b64url+gzip→query]`, `[url→json]`, `[jwt]`, `[multipart→json]`, and `[html-in-json]`. Always re-apply the exact wire encoding (including unpadded Base64url or form-encoding where tagged) in your reproduced client requests.
- **Use `--json` for programmatic parsing.** Every query subcommand supports `--json` on `stdout`. `stdout` carries data only; `stderr` carries cold **Index** build notices and errors.

## Operational Reference

- **Stateless file addressing:** positional `<file.mitm>`, `-f/--file <file.mitm>`, or `MITM_FILE` env var.
- **Flow filtering:** `mitm-inspect flows <file.mitm> [--host H] [--url-pattern REGEX] [--method M] [--status 200|2xx|4xx|ERR] [--since ID] [--until ID] [--all] [--json]` lists matching Flows with the same default Noise filtering as `overview`.
- **Fixture export:** single `mitm-inspect export <file.mitm> <#id> --side req|resp -o <path> --json`; bulk `mitm-inspect export <file.mitm> --flows IDS|--url-pattern REGEX|--host H|--signal --side req|resp|both --out-dir DIR [--max-bytes N] [--json]` writes numbered body files plus `manifest.json` (budget-safe skip over the cap).
- **Request-wire diff:** `mitm-inspect diff [file.mitm] <#id-a> <#id-b>` (positional capture, `-f/--file`, or `MITM_FILE`) or `mitm-inspect diff <cap-a.mitm> <#id-a> <cap-b.mitm> <#id-b> [--ignore-values FIELD ...] [--mask [FIELD] ...] [--json]`; reports headers/cookies/query/body structurally with encoding-mismatch detection and same-capture dynamic-value normalization.
- **Cache management:** `mitm-inspect cache <list|clear|rebuild> [file.mitm]` (`cache list <file.mitm>` shows only that Capture's Index; omit it to list all; override cache directory with `--cache-dir` or `MITM_ANALYZER_CACHE_DIR`).
- **Full flags:** run `mitm-inspect <command> --help` instead of guessing options.
