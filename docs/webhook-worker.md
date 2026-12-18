# Native webhook delivery worker

Disabled by default. Do not enable on a production system until compilation, mock HTTPS tests, network firewall egress restrictions and authorized broker integration testing have passed.

## Activation

- Configure an HTTPS callback, issue a signing key and verify endpoint ownership (see webhook-endpoint-verification.md).
- Obtain company authorization for metadata delivery and use Authorize metadata delivery in the administrator workspace. This explicitly includes existing queued and future events for that subscription. Revocation or destination/key changes prevent future dispatches.
- Configure NOVASTAFF_WEBHOOK_ALLOWED_URLS as a comma-separated list of exact approved HTTPS URLs (maximum 32). Set NOVASTAFF_WEBHOOK_DELIVERY=1 and restart only after independent firewall allowlisting and blocking internal/special routes. Invalid or empty URL configuration disables the worker. Verification probes have a separate opt-in.
- One worker per application process; a SQLite immediate transaction ensures a queue entry is not reserved twice across processes sharing the same database. The loop works through allowlisted URLs sequentially, pausing two seconds between each. Do not use multiple independent copies of the database to serve the same subscription.

## Payload

A signed JSON object with schema_version, event_type, event_id, entity_id and delivery_id. No names, resumes, contact details, account or tax identifiers, timesheets, wages or documents. IDs are internal references, not authentication credentials. Only job.created, contract.created and submission.created are permitted. Recipient must deduplicate on stable delivery_id within the sender/subscription context before acting. See signing and network policy docs.

## Failure behavior

The worker rechecks company scope, proof validity, approval and key/destination revision immediately before sending, with no database mutex held across network awaits. The original endpoint hostname is validated over TLS, every attempt uses freshly validated pinned addresses and redirects are disabled. Revocation cannot recall an already dispatched request; a small race exists between the final database authorization check and network dispatch.

DNS/client preparation failures before a request are safe to retry using the existing bounded backoff. Unsafe URLs/addresses and malformed or unavailable delivery data are recorded as permanent failures. HTTP 2xx is delivered; redirects and most 4xx are permanent; 408, 429, 5xx and transport errors are uncertain and never automatically retried. Outcomes are persisted against the original reservation even if approval or configuration changes during the request. Expired reservations are not reclaimed; an administrator must reconcile them as uncertain. No credentials or payloads are logged. Queue states reflect actual attempt results.

## Validation required

Run cargo test and establish a reproducible Cargo.lock. Verify the deployment firewall independently. Use an authorized synthetic broker endpoint with valid TLS to test delivery, denial, revocation, timeouts, response classification, cross-company access prevention, and crash/restart reconciliation. Do not send actual candidate data during tests.
