# Email-to-Ticket Ingestion — Implementation Plan

## 1. Define the ingestion source

Choose one email source path:
1. **IMAP polling** (fastest to launch, works with most mailboxes) ← MVP
2. Microsoft Graph webhook (best for Outlook/365 production)
3. Gmail Pub/Sub webhook (best for Gmail production)

---

## 2. Add a mailbox ingestion service

- Background worker that runs every 30–60 seconds
- Read unread messages from a dedicated inbox (e.g. `requests@yourdomain`)
- Parse sender, subject, body, received time, attachment metadata
- Mark message as processed **only after** ticket creation succeeds

---

## 3. Parse email into ticket fields

| Ticket Field     | Source                                                              |
|------------------|---------------------------------------------------------------------|
| `requester`      | Sender display name or email                                        |
| `requesterDept`  | Subject tag `[Dept: HR]` (optional)                                 |
| `facility`       | Subject tag `[Facility: Main]` (optional)                           |
| `priority`       | Keyword detection: `urgent`, `high`, `asap`                         |
| `type`           | Default `other`; detect printing if file path or attachment present |
| `description`    | Subject + cleaned plain-text body                                   |
| `filePath`       | Path-like text or attachment name if printing                       |

---

## 4. Add idempotency and dedupe

New table: `processed_emails`
- `provider_message_id`
- `mailbox`
- `processed_at`
- `created_ticket_id`

Before creating a ticket: check if `provider_message_id` already exists.
Prevents duplicate tickets on retries or restarts.

---

## 5. Safe content handling

- Strip HTML → plain text
- Remove signatures and quoted reply chains
- Truncate very long bodies to a safe size
- Ignore dangerous attachment types (executables, etc.) unless required

---

## 6. Connect to existing ticket API

Reuse the existing create-ticket flow. Set a source marker in `specialInstructions`:

```
Source: Email
Sender: user@domain
Message-ID: <provider-id>
```

Optionally auto-assign based on department/facility mapping rules.

---

## 7. Observability and audit

Log per-run ingestion results:
- Fetched count
- Created count
- Skipped (already processed) count
- Failed count

Add retry with exponential backoff for mailbox/API failures.
Future: small admin view or endpoint to inspect failed parses.

---

## 8. Controls and security

- Mailbox app password or OAuth secret from environment variables only
- Restrict allowed sender domains if needed
- Feature flag: `EMAIL_INGEST_ENABLED=true` to toggle safely

---

## 9. Testing and rollout

**Unit tests:**
- Parser from sample emails
- Dedupe behavior
- Priority detection

**Integration tests:**
- Fake email in mailbox → creates exactly one ticket
- Same email again → no duplicate

**Rollout:**
1. Stage environment first
2. Monitor for one day
3. Enable production mailbox

---

## MVP Sequence

1. IMAP polling worker
2. `processed_emails` dedupe table
3. Parser + field mapping
4. Ticket creation hook
5. Logs + feature flag
