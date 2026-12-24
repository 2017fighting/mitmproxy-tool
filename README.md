# mitm-inspect

`mitm-inspect` is a standalone Python CLI tool and companion Agent Skill for analyzing native `mitmproxy` `.mitm` captures without overflowing LLM context windows. It indexes each capture once into a local SQLite Index (with FTS5) so repeated queries run in milliseconds with zero `mitmproxy` import overhead. Built for AI agents and engineers reverse-engineering HTTP/HTTPS and WebSocket business workflows.

## Requirements

- Python `>= 3.12`
- [`uv`](https://docs.astral.sh/uv/)

## Installation

Install the `mitm-inspect` CLI globally from a local clone with `uv`:

```bash
uv tool install .
```

For an editable install while developing locally:

```bash
uv tool install --editable .
```

To run directly from the repository environment without installing globally:

```bash
uv sync
uv run mitm-inspect --help
```

## Configuration

`mitm-inspect` is stateless and never writes files into the capture's source directory.

- **Capture file addressing:** pass `<capture.mitm>` positionally, with `-f`/`--file <capture.mitm>`, or via the `MITM_FILE` environment variable. Flow IDs accept `154` or `#154`.
- **Index cache directory:** defaults to `$XDG_CACHE_HOME/mitm-analyzer/` (fallback `~/.cache/mitm-analyzer/`). Override with `--cache-dir <dir>` or the `MITM_ANALYZER_CACHE_DIR` environment variable.
- **Output streams:** `stdout` emits data only (compact text by default, or machine-readable JSON with `--json`); `stderr` emits cold index build notices and errors.

## Quick start

```bash
export MITM_FILE=/path/to/session.mitm

# 1. Scope hosts and inspect the noise-filtered Signal timeline
mitm-inspect overview

# 2. Map Server Set-Cookie, JS-written, and pre-existing cookies
mitm-inspect cookies --host api.example.com

# Cross-host redirect/3DS cookie hop chain
mitm-inspect cookies --flow 155..200
mitm-inspect cookies --host-chain shop.example.com,pay.adyen.com

# 3. Inspect a Flow's headers and budget-safe JSON/form/HTML Skeleton
mitm-inspect show #42

# 4. Trace dynamic token, cookie, header, query, or structured-blob provenance
mitm-inspect trace #42 --header x-csrf-token
mitm-inspect trace #42 --all-fields

# 5. Drill a JSON path or extract HTML forms/JS state
mitm-inspect body #42 --path .data.items[0]
mitm-inspect body #42 --schema
mitm-inspect body #43 --html

# 6. Diff two Flows' request wires and bulk-export fixtures for offline tests
mitm-inspect diff #42 #43 --ignore-values sessionId
mitm-inspect diff cap-a.mitm #155 cap-b.mitm #155 --json
mitm-inspect export --flows 155,156,157,182 --side both --out-dir fixtures/
```

Run `mitm-inspect <command> --help` for the complete option list of any subcommand.

## Commands

All query subcommands accept `-f/--file`, `--cache-dir`, and `--json`.

| Command | Arguments & Verified Flags | Purpose |
| --- | --- | --- |
| `overview` | `[CAPTURE]` `--host` `--exclude-host` `--all` `--include-static` `--limit` `--offset` `--json` | Full Host Summary Table and compact chronological Signal timeline (80-row default cap); repeated request bodies collapse as `×N [#a..#b]` with `[repeat]` and expose `duplicate_of`; `--json` adds derivable `error_category` for transport ERR Flows (`tcp_reset`/`timeout`/`tls`/`dns`/`unknown`) and emits `null` for plain HTTP 4xx/5xx responses |
| `flows` | `[CAPTURE]` `--host` `--url-pattern REGEX` `--method` `--status CODE\|Nxx\|ERR` `--since ID` `--until ID` `--all` `--json` | Filter Flows directly by host, URL regex, method, status/ERR, and Flow ID range; default Noise filtering matches `overview` |
| `show` | `<CAPTURE> <ID>` `--all-headers` `--max-bytes` `--json` | Budget-safe (`4096 B` default) single-Flow headers, Skeleton bodies, and decoded hints; transport ERR Flows (`error_msg`) include full error string, elapsed, byte counts, connection/TLS metadata, error category (a generic `connection closed` on an HTTPS Flow whose TCP connected but TLS never established is derived as `tls`), derived `failure_stage` (`tls_handshake`/`tcp_connect`/`after_tls`/`client_abort`), `replay_state` (`initial`/`replayed:<mode>`), per-side connection source (`established in this Flow` vs `reused from Flow #N`), server connection timeline (TCP/TLS/closed offsets), and explicit missing-detail notes; plain HTTP 4xx/5xx responses emit neither `ERROR DETAIL` nor a category |
| `body` | `<CAPTURE> <ID>` `--side req\|resp` `--path EXPR` `--keys` `--schema` `--html` `--raw` `--max-bytes` `--json` | Drill JSON paths/slices, list keys, render a typed JSON schema tree (`--schema`: types, nullability, heterogeneous array variants grouped by discriminator/key-set with counts over every array element (no sampling), required/optional fields, truncated samples, low-cardinality string enums; budget-safe downgrade + hints), extract HTML/3DS forms & JS state, or output raw decoded bodies |
| `search` | `<CAPTURE> <PATTERN>` `--host` `--side req\|resp` `--all` `--limit` `--regex`/`-E` `--case-sensitive` `--json` | Fast SQLite FTS5 and regex search across URLs, headers, bodies, WebSocket frames, and decoded artifacts |
| `trace` | `<CAPTURE> (<VALUE> \| <ID> --field\|--cookie\|--header\|--query NAME \| <ID> --all-fields)` `--side req\|resp` `--max-bytes` `--all` `--json` | Trace dynamic parameter Provenance from origin across encoding hops to downstream consumers; container `--field` paths report child paths and missing paths list top-level keys; `--all-fields` batches every non-constant leaf (JSON body fields, request query params, named cookies, custom headers) into one budget-safe table (`--side` defaults to `req`, `--max-bytes` default 4096) showing earlier causal origin or `unproduced` (matching JSON `origin.status`, meaning client-supplied/pre-existing) / prior `static JS` (later Flows are never reported as causal `ORIGIN` and are separated into `ECHO` / JSON `echoes` and `echo_count`); `--side resp` excludes request query params, and `--json` also honors `--max-bytes` via value truncation (`value_truncated`), item omission (`omitted_by_budget`), `truncated: true`, and hints |
| `cookies` | `[CAPTURE]` `--host` `--flow A..B` `--host-chain HOSTA,HOSTB` `--json` | Per-host cookie lifecycle (Server `Set-Cookie`, JS-written from prior responses, Pre-existing); `--flow`/`--host-chain` switch to a chronological cross-host hop view showing cookies set/sent per hop, `Domain`/`Path`/`SameSite`/`Partitioned` constraints, JS-written origins, cross-host carried cookies, and third-party restriction notes (Noise hops hidden unless in range count) |
| `ws` | `<CAPTURE> <ID>` `--all-frames` `--limit` `--offset` `--json` | Inspect WebSocket frames with repeated heartbeat collapsing (`×N`) and text/JSON/SignalR decoding |
| `export` | single: `<CAPTURE> <ID>` `--side req\|resp` `-o/--output PATH` `--json`; bulk: `<CAPTURE>` `--flows IDS`\|`--url-pattern REGEX`\|`--host H` `--signal` `--side req\|resp\|both` `--out-dir DIR` `--max-bytes N` `--json` | Single-flow export writes the decoded raw body (`-o` or auto temp file). Bulk mode writes `000155_req.json`/`000155_resp.json` (`.json`/`.html`/`.txt` for text, `.bin` for binary) plus `manifest.json` with Flow ID, timestamp offset, method, URL, status, content-type, encoding tag, decoded and raw wire sizes (gzip requests report compressed wire `raw_size`), and extracted artifact summaries; decoded bodies larger than `--max-bytes` (default `1000000`) are skipped rather than written, and `--signal` restricts to non-Noise Flows |
| `diff` | `<CAPTURE> <ID_A> <ID_B>`, `-f/MITM_FILE <ID_A> <ID_B>` (same capture), or `<CAPTURE_A> <ID_A> <CAPTURE_B> <ID_B>` `--ignore-values FIELD` (repeatable) `--mask [FIELD]` `--json` | Per-section request-wire compare (headers / cookies / query / body) with structural awareness: missing/extra keys, type changes, array length changes, key-order changes, and encoding-assumption mismatches (e.g. padded vs unpadded Base64url with the same decoded payload). Same-capture diffs normalize dynamic values (tokens/IDs/timestamps) and highlight semantic changes such as status, error message, and form fields; `--ignore-values` suppresses named value diffs and bare `--mask` masks auto-detected dynamic fields |
| `cache` | `<list [CAPTURE] \| clear [CAPTURE] \| rebuild [CAPTURE]>` `--cache-dir` `--json` | Inspect, clear, or force-rebuild cached SQLite Indexes; `list CAPTURE` (or `-f`) shows only that Capture's entry |

## Agent Skill registration

The companion Agent Skill lives in [`skills/mitm-inspect/SKILL.md`](skills/mitm-inspect/SKILL.md). Register `skills/mitm-inspect` with your coding agent using a symlink to your local checkout:

- **pi:**
  ```bash
  mkdir -p ~/.pi/agent/skills
  ln -s "$(pwd)/skills/mitm-inspect" ~/.pi/agent/skills/mitm-inspect
  ```
- **Claude Code:**
  ```bash
  # User-level
  mkdir -p ~/.claude/skills
  ln -s "$(pwd)/skills/mitm-inspect" ~/.claude/skills/mitm-inspect

  # Or project-level
  mkdir -p .claude/skills
  ln -s /path/to/mitm-inspect/skills/mitm-inspect .claude/skills/mitm-inspect
  ```
- **Codex:**
  ```bash
  mkdir -p ~/.codex/skills
  ln -s "$(pwd)/skills/mitm-inspect" ~/.codex/skills/mitm-inspect
  ```
  (You can also symlink once into `~/.agents/skills/mitm-inspect` if your agent setup shares `~/.agents/skills`.)
- **chezmoi:**
  Track the skill inside your chezmoi source directory so `chezmoi apply` keeps it synced across machines:
  ```bash
  mkdir -p "$(chezmoi source-path)/dot_agents/skills/mitm-inspect"
  cp skills/mitm-inspect/SKILL.md "$(chezmoi source-path)/dot_agents/skills/mitm-inspect/SKILL.md"
  chezmoi apply
  ```
  (Or create a chezmoi symlink template `symlink_dot_agents/skills/mitm-inspect` pointing to your local clone path.)

## Releasing

Pushing a version tag runs tests, builds the sdist/wheel, and publishes a GitHub Release:

```bash
# Bump `project.version` in pyproject.toml and `__version__` in src/mitm_inspect/__init__.py
git tag v0.1.0
git push origin v0.1.0
```

The tag must be `v<project.version>` (for example `v0.1.0`); the workflow fails otherwise.

## Testing

```bash
uv run pytest -q
```

Real-corpus baseline tests automatically skip when the external sample `.mitm` capture is absent; all synthetic unit, edge-case, and end-to-end smoke tests run unconditionally.

## Documentation

- [Domain Glossary](GLOSSARY.md) — shared terminology (**Capture**, **Flow**, **Noise**, **Signal**, **Soft-404**, **Redirect Chain**, **Skeleton**, **Provenance**, **Index**)
- [Companion Agent Skill](skills/mitm-inspect/SKILL.md) — 5-step progressive reverse-engineering playbook and context-protection guardrails
