# Backup and recovery operations

Run on the NovaStaff server as root. Backups contain private records, password hashes, MFA keys, SMTP credentials and TLS private keys. Store them with restricted access and encrypt any offsite copy.

## Daily schedule and manual backup

The installer enables novastaff-backup.timer (02:00 UTC plus up to 15 minutes). Check systemctl list-timers novastaff-backup.timer and journalctl -u novastaff-backup.service. For an immediate backup run systemctl start novastaff-backup.service. Verify the resulting archive using bash /usr/local/lib/novastaff/verify-backup.sh ARCHIVE.

## Optional retention

By default, nothing is deleted. To enable 30-day retention, as root write 30 followed by a newline to /etc/novastaff/backup-retention-days and set ownership root:root and mode 0600. Values from 7 to 3650 days are supported. The backup script prunes only matching local archive names after a new verified archive has been published and preserves at least seven newest archives. Recovery staging directories are excluded. Monitor disk capacity separately.

## Recovery drill (non-destructive)

Use a trusted archive and run bash /usr/local/lib/novastaff/verify-backup.sh ARCHIVE --stage. Record the returned root-only staging directory. Check database integrity and confirm the MFA key corresponds to the database snapshot. Do not start a recovered instance with outbound email enabled: older queue entries may be replayed. Rehearse restoration on an isolated disposable LXC with networking restricted, using the same NovaStaff version. Verify login, documents, MFA, and representative business records. Rotate or revoke stale credentials as appropriate.

## Live recovery gates

A live restore must be a separate approved maintenance operation. First preserve a fresh backup and an independent rollback copy, stop NovaStaff and its backup timer, confirm no worker or database writer is running, and restore the database and its matching MFA key as a pair. Never reuse stale SQLite WAL or SHM files with a restored database. Review all email queue states and leave SMTP disabled until reconciled. Validate ownership, permissions, database integrity and application login before reopening service. If validation fails, return to the preserved rollback copy. No automated live restore is supplied by this change.

Checksums detect accidental damage, not malicious archive replacement. A successful verification does not establish that all business data is recoverable or that a particular restore is authorized.
