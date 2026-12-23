# mitm-analyzer

A CLI tool and companion Agent Skill for analyzing mitmproxy captures during API reverse-engineering and business-flow reproduction without overflowing LLM context windows.

## Language

**Capture**:
A single mitmproxy `.mitm` file recording a user session or transaction attempt.
_Avoid_: Dump, trace, log, recording

**Flow**:
A single recorded HTTP request/response exchange or WebSocket connection inside a **Capture**, identified by a stable sequential ID.
_Avoid_: Request, call, entry, item

**Noise**:
Non-business **Flows** (such as static assets, analytics, ad trackers, **Soft-404** pages, and unrelated third-party telemetry) that obscure the target business API sequence.
_Avoid_: Junk, static files, irrelevant requests

**Signal**:
A non-**Noise** **Flow** that participates in the target business workflow (business APIs, booking/3DS HTML pages, payment redirects/callbacks, and failed or retried business requests).
_Avoid_: Valid request, business call, target flow

**Soft-404**:
An HTTP `200 OK` response (typically an error HTML page such as `/en/not-found`) triggered by a missing resource or redirect that masquerades as a successful response.
_Avoid_: Fake 200, error page

**Redirect Chain**:
A linked sequence of `3xx` **Flows** ending at a terminal response, collapsed into a single overview entry while preserving individual **Flow** IDs and lifting intermediate `Set-Cookie` or query-parameter tags.
_Avoid_: Redirect loop, jump sequence

**Skeleton**:
A compact structural summary of a large payload (such as a JSON key/type tree with array lengths and truncated samples) that conveys shape without exposing raw content.
_Avoid_: Preview, snippet, truncated body

**Provenance**:
The origin of a dynamic value (token, cookie, header, or body field) used in a **Flow**, traced back to the earliest prior **Flow** that produced it.
_Avoid_: Source, origin lookup, reverse search

**Index**:
The local cached representation derived from a **Capture** that enables fast repeated querying, body drilling, and **Provenance** lookups without re-parsing the `.mitm` file.
_Avoid_: Database, cache file, snapshot
