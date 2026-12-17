# Native integration event outbox

Internal SQLite triggers record job.created, invoice.issued, contract.created, submission.created, submission.stage_changed and timesheet.status_changed in the same transaction as the source action. Events expose an internal entity identifier and UTC creation time in the administrator dashboard. They do not contain a historical entity snapshot, actor identity or tenant-specific delivery authorization. No outbound delivery is enabled. Next steps: tenant-scoped subscriptions, durable delivery attempts, signed messages, endpoint validation and retry limits. Do not expose the unfiltered internal event table to broker clients.

Run cargo test --locked and verify trigger rollback, repeated stage updates and access isolation before deployment. Establish retention before production use.
