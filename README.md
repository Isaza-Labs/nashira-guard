# nashira-guard

An inline guard for internal chat and report pages, with a session watch and a page gate, that hands its judgment
calls to Nashira. Authored by Hector Isaza; the code comes from the Nashira repository (`examples/replay` and
two modules of `examples/attack-response`, at commit `e55c1a0`), Apache-2.0 (see `LICENSE` and `NOTICE`).

It talks to Nashira only through Nashira's HTTP API and webhooks: it posts signed webhook events, reads workflow runs
for held-reply verdicts, and Nashira's workflows call the guard's admin API to block a session.

Status: validated in a lab replay of one attack pattern on synthetic data, not run in production. Read
[Limits](#limits) before deploying.

## What is here

| Path | What it is |
|---|---|
| `guard/inline_guard.py` | The inline guard (the container's default command). Sits between a front gate and the pages. |
| `guard/session_watch.py` | Reads the guard's records and sends whole-session summaries to Nashira as a second opinion. |
| `guard/gate.py` | The page gate (optional front layer) and the admin API that the guard also serves. |
| `guard/source_blocks.py` | The block store: role-limited, time-bounded blocks; only the admin role lifts one. |
| `guard/classifier.py`, `auth.py`, `fileio.py`, `httpbits.py` | Gate classifier client, sign-in, owner-only files, bounded HTTP bodies. |
| `guard/sanitize.py`, `event_forwarder.py` | Credential masking and webhook signing (`X-Nashira-Signature`, HMAC-SHA256). |
| `config/*.example.json` | Example configs for the guard, the session watch and the gate. Placeholders only. |
| `nashira/` | The Nashira config pack: workflows, classify instructions, thresholds, `.env.example`. See `nashira/README.md`. |
| `tests/` | Unit and loopback HTTP tests. `tests/fakes/` holds test-only fake pages; they are not in the image. |
| `Dockerfile` | Container for the guard or the session watch. Stdlib Python, no packages, non-root, read-only files. |

## How it works

- **Identity, not address.** A verified page token, else the guard's signed session cookie, else an anonymous
  fingerprint (address plus user-agent hash). A block applies to that identity, so people who share a NAT address
  are not locked out together.
- **Fast checks, no model.** Each identity collects kill-chain stages (recon, probe, auth, injection, credential,
  exfil) with a 30-minute decay; three stages block it for 15 minutes. Replies are capped per reply, per session and
  per streak of large replies.
- **Held replies.** Report data to a high-risk caller waits for Nashira's `nashira-guard-screen` verdict; only a
  valid `benign` at confidence 0.7 or more releases it. Errors and timeouts refuse.
- **Escalation.** New stages and rule blocks go to Nashira without waiting. A valid `attack` at 0.9 or more blocks
  the identity through the admin API for 15 minutes (retried once if the call fails), verifies it, offers an
  admin a 6-hour extension and emails an alert.
- **Session watch.** Whole-session counts go to `nashira-session-watch`; a confident verdict blocks the same way.
- **Admin API.** `GET /v1/check?source=` (open), `POST /v1/source-blocks` (`model` or `approved` token),
  `DELETE /v1/source-blocks` (`admin` token only, which no workflow holds). Every reply closes its connection.
- **Records.** Owner-only JSON lines with identities, masked paths, stages, sizes, timings and verdicts, never
  prompt or reply text.

## Run the tests

```sh
cd tests && python3 -m unittest discover -p 'test_*.py'
```

Python 3.10 or later, stdlib only. The HTTP tests bind loopback ports.

## Run it

1. Set up Nashira with the config pack (`nashira/README.md`). Note the webhook routes, the guard-screen workflow id
   and the webhook secrets it gives you.
2. Write `/config/guard.json` from `config/guard.example.json`, and the owner-only (0600) files it names under
   `/secrets`: the webhook secret, a Nashira login for reading runs, the admin-API role tokens
   (`{"model": ..., "approved": ..., "admin": ...}`, each at least 32 characters), and the page-token secret.
3. Build and run the image read-only, with `/config` and `/secrets` mounted read-only and `/data` writable:
   `--read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp`.
4. The session watch is the same image with the command
   `python -u /app/session_watch.py --config /config/session-watch.json`, reading the guard's records from `/data`.
5. The gate is optional: `python -u /app/gate.py --config /config/gate.json`. Its incidents file stays local here;
   forwarding gate incidents to Nashira uses a separate forwarder and workflow that are not in this repository.

`mode: observe` keeps identities, stages and records and enforces only live blocks; nothing goes to Nashira.

## Limits

- Tested in a lab replay of one attack pattern on synthetic data, not in production.
- Anonymous users of a shared dashboard cannot be told apart from an attacker using the same anonymous login without
  sign-in. In the lab, a dashboard panel that shared the attacker's anonymous login lost refreshes after the block.
- Pre-aged spoofed browser cookies can pull up to the per-session cap without holds; closing that needs sign-in.
- The guard's detectors are tuned to the pages it protected in the lab (a page list, a report bot, a sign-in page).
  Other applications need their own paths, page hosts and caps.
