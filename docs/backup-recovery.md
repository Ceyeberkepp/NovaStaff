# Local backup and verification

Run from the reviewed NovaStaff checkout as root on the LXC with Python 3.11+:
`python3 scripts/backup.py create`. This uses SQLite's online backup API and
does not restart NovaStaff, overwrite the database, or reconfigure Nginx.
It creates a private archive under /var/backups/novastaff and publishes only
the timestamp and byte count to the administration dashboard. The shared
backup lock prevents concurrent updates using scripts/update.sh when installed.
Do not rotate credentials while backup runs.

Verify a trusted archive with `python3 scripts/backup.py verify ARCHIVE`.
Verification checks exact regular archive members, checksums, MFA key length,
SQLite integrity and foreign keys. Checksums are not authentication. Archives
contain personal data and authentication/TLS/SMTP secrets: restrict access,
encrypt before offsite transfer and maintain independent copies. No automatic
deletion, scheduled timer or production restore is enabled in this phase.

Rehearse recovery on an isolated disposable LXC with outbound email and webhooks
disabled. Match database and MFA key; restore on the corresponding release,
verify representative records, document access and login. Do not reuse old
WAL/SHM files. Live recovery requires a separate maintenance plan, rollback
checkpoint and reconciliation of external delivery/payment effects. Never
restore a database merely because the timestamp in the dashboard is recent.
