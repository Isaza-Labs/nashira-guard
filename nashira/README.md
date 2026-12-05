# Nashira config pack for nashira-guard

| File | What it is |
|---|---|
| `workflows/guard-screen.json` | `nashira-guard-screen`, trigger `guard-request` (webhook). Judges held replies and stage events; on a valid `attack` at 0.9 or more it blocks the identity for 15 minutes, retries the block once on failure, verifies, offers a 6-hour extension and emails. |
| `workflows/guard-session-watch.json` | `nashira-session-watch`, trigger `session-watch` (webhook). The same, on whole-session summaries from the session watch. |
| `workflows/guard-apply-approved-block.json` | `nashira-guard-apply-approved-block`, trigger `guard-apply-approved` (webhook). Runs when an admin approves an extension; applies it with the approved-role token, retried once on failure, then confirms. |
| `instructions/*.txt` | The two classify instructions, as in the workflows (a test keeps them equal). Each stays under the classify step's 2,000-character limit, with at most 16 evidence fields. |
| `thresholds.json` | Every threshold in one place, for review. A test checks it against the workflows and the guard's defaults. |
| `.env.example` | The placeholder values to fill in. Placeholders only. |

## Placeholders in the workflows

| Placeholder | Value |
|---|---|
| `__PROVIDER__` | The LLM provider name configured in Nashira for the classify steps. |
| `__ALERT_RECIPIENT__` | Where alert email goes. |
| `__GUARD_ADMIN_URL__` | The guard's admin API as Nashira reaches it (scheme, host, port; no trailing slash). |
| `__APPLY_TRIGGER_ID__` | The workflow trigger id of `guard-apply-approved`. Create the apply workflow first, then fill this in the other two. |

Secrets are referenced by name only (`${secret:secret:gate-model-token:value}`,
`${secret:secret:gate-approved-token:value}`). Store their values in Nashira's secret store; they must equal the
`model` and `approved` tokens in the guard's admin token file. No workflow holds the `admin` token, so no workflow
can lift a block.

## Install

1. Replace the placeholders (from your filled-in `.env`) in a copy of each workflow file. Do not commit the copy.
2. Through Nashira's API, in this order: create `nashira-guard-apply-approved-block` and its webhook trigger, then
   `nashira-guard-screen` and `nashira-session-watch` with their webhook triggers. Each node's `snippet` is a
   baseline snippet slug (`baseline-llm-classify`, `baseline-catalogued-api-call`, `baseline-approval`,
   `baseline-email-send`); map it to that snippet's id on your instance.
3. Give the guard the `guard-request` route, the guard-screen workflow id and the trigger's webhook secret; give the
   session watch the `session-watch` route and its secret.
