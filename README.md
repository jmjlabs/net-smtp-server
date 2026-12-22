# net-smtp-server

RFC 5321 ESMTP mail receiver and spooling server in Go 1.27 supporting `EHLO`/`HELO`, `STARTTLS`, constant-time `AUTH PLAIN` (RFC 4954), `SIZE` enforcement, open-relay domain guards, dot-unstuffing transparency, and a Go WebAssembly protocol playground.

## System Intention & Functional Specification

`net-smtp-server` implements an ESMTP submission and local-domain ingress daemon engineered around strict envelope state transitions:

- **RFC 5321 Envelope State Machine:** Enforces command ordering (`EHLO`/`HELO` -> optional `STARTTLS` / `AUTH PLAIN` -> `MAIL FROM` -> one or more `RCPT TO` -> `DATA`), supports `RSET`, `NOOP`, `VRFY`, `PIPELINING`, and `QUIT`, and rejects out-of-sequence commands with `503`.
- **Transport Upgrade & Authentication:** Supports opportunistic `STARTTLS` negotiation (resetting envelope greeting state post-handshake as required by RFC 3207) and constant-time `AUTH PLAIN` verification in both single-line and `334` challenge-response forms.
- **Anti-Abuse & Resource Caps:** Enforces open-relay prevention by restricting unauthenticated `RCPT TO` domains to `AllowedDomains`, validates `SIZE=` declarations and live `DATA` stream byte counts (`552`), caps recipient lists (`452`), and limits concurrent TCP sessions (`421`).
- **Dot Transparency & Dual Spooling:** Strips leading stuffing dots (`..` -> `.`) per RFC 5321 Section 4.5.2 and delivers messages to a bounded thread-safe memory store plus optional `.eml` disk spool files.

## Architecture & Data Flow

```text
  SMTP Peer (MTA / MUA)
          |
          v
 +-------------------------------------------------------+
 |                    net-smtp-server                    |
 |                                                       |
 |  +-------------------+     +-----------------------+  |
 |  | TCP Accept Loop & |---->| Session State Machine |  |
 |  | MaxConns Semaphore|     | EHLO / STARTTLS / AUTH|  |
 |  +-------------------+     +-----------+-----------+  |
 |                                        |              |
 |                                        v              |
 |                            +-----------------------+  |
 |                            | Envelope & Relay Guard|  |
 |                            | - MAIL FROM + SIZE=N  |  |
 |                            | - RCPT AllowedDomains |  |
 |                            +-----------+-----------+  |
 |                                        |              |
 |                                        v              |
 |                            +-----------------------+  |
 |                            | DATA Dot-Unstuffer    |  |
 |                            | & Mailbox .eml Spool  |  |
 |                            +-----------------------+  |
 +-------------------------------------------------------+
```

## Module Responsibilities

| Module / File | Responsibility |
| :--- | :--- |
| `cmd/net-smtp-server/main.go` | CLI flag parsing, JSON structured logging, mailbox spool setup, signal handling, and `-demo` CLI walkthrough mode. |
| `internal/smtp/server.go` | RFC 5321 ESMTP command parser, `STARTTLS` upgrade handler, constant-time `AUTH PLAIN`, relay domain guard, `DATA` dot-unstuffer, and graceful drain. |
| `internal/mailbox/store.go` | Thread-safe bounded ring retention of delivered messages with optional `.eml` file persistence. |
| `internal/demo/demo.go` | In-memory `net.Pipe()` ESMTP transcript runner shared by `make demo` and the Go WebAssembly playground. |
| `cmd/wasm-demo/main.go` | `GOOS=js GOARCH=wasm` bridge exporting interactive ESMTP session execution to `web/`. |
| `internal/smtp/server_test.go` | Standard-library `net/smtp` interoperability tests (`StartTLS`, `PlainAuth`, dot transparency) and state-machine negative tests. |

## Design Decisions & Trade-offs

- **Post-`STARTTLS` State Reset:** Per RFC 3207 Section 4.2, a server must discard prior `EHLO` and envelope knowledge once a TLS handshake completes so attackers cannot inject pre-TLS plaintext envelope commands into an encrypted session. `handleSTARTTLS` resets `greeted` and envelope state immediately after `tlsConn.Handshake()`.
- **Drain-Then-Reject on Oversized `DATA`:** Rather than abruptly tearing down the TCP socket mid-stream when `DATA` exceeds `MaxMessageSize` (which causes MTAs to retry aggressively as a transient network drop), the server stops buffering excess bytes, consumes lines until `<CRLF>.<CRLF>`, and returns a deterministic permanent `552 5.3.4` status.
- **Authenticated Relay Exemption:** Unauthenticated peers are restricted to `AllowedDomains` to prevent open relaying, while sessions authenticated via `AUTH PLAIN` are permitted to submit outbound recipients across external domains.

## Time & Space Complexity

*Note: Complexity assumes $R$ recipients per envelope, message payload length $M$, and $K$ retained in-memory mailbox entries.*

| Operation | Time Complexity | Space Complexity |
| :--- | :--- | :--- |
| ESMTP Command & Path Parsing | $O(L)$ for command line length $L$ | $O(L)$ bounded by 2 KiB line cap |
| Relay Domain Lookup | $O(1)$ average hash lookup | $O(D)$ for $D$ allowed domains |
| `DATA` Stream Dot-Unstuffing | $O(M)$ single pass | $O(M)$ capped at `MaxMessageSize` |
| Mailbox Ring Insertion | $O(1)$ amortized (up to $O(K)$ shift at cap) | $O(K \cdot M)$ bounded retention |

## Edge Cases Handled

- **RFC 5321 Dot-Stuffing Transparency:** Lines beginning with `.` other than the solo terminator `.` have their leading period stripped so user lines starting with periods arrive uncorrupted.
- **Null Reverse-Path (`MAIL FROM:<>`):** Permitted per RFC 5321 for DSN bounce notifications while empty `RCPT TO:<>` forward paths are rejected with `501`.
- **Two-Step vs. Initial-Response `AUTH PLAIN`:** Handles both `AUTH PLAIN <base64>` and bare `AUTH PLAIN` followed by a `334 ` challenge continuation line.
- **Nested `MAIL FROM` Commands:** Rejects a second `MAIL FROM` inside an active transaction unless `RSET` or `DATA` completion resets the envelope.

## Usage & Verification Commands

```bash
# Run formatting check, static analysis, and race-detector test suite
make lint
make test

# Run self-contained local CLI ESMTP walkthrough
make demo

# Build server binary and static GitHub Pages WASM playground (./dist)
make build
make build-pages

# Start ESMTP server on port 2525 spooling .eml files to ./spool
./bin/net-smtp-server -addr :2525 -domain mx.jmjlabs.local -allowed-domains jmjlabs.local -spool-dir ./spool
```

## Key Engineering Learnings

- **Multiline `250-` ESMTP Greeting Framing:** Every capability line except the final line must use a hyphen (`250-SIZE ...`) and the final line must use a space (`250 AUTH PLAIN`); misplacing the separator stalls standard clients like Go's `net/smtp.Client`.
- **Constant-Time Credential Verification:** Splitting the NUL-delimited RFC 4616 `authzid\x00authcid\x00passwd` payload and comparing username and password via `subtle.ConstantTimeCompare` avoids credential-prefix timing leaks.
