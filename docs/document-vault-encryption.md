# Document content encryption

NovaStaff encrypts PDF bytes with AES-256-GCM using random nonces and a
domain-separated key derived from the existing 32-byte MFA master key.
The document ID and plaintext SHA-256 digest are authenticated. Admin
downloads, external signature evidence and native signer access use the
same authenticated read path; the original bytes and hash are preserved.

Before updating, take a verified offline database/configuration backup.
Keep the matching MFA key private: replacing or losing it prevents access
to sealed PDFs and other protected material. Startup migrates legacy PDFs
transactionally after validating their shape and digest, then validates
all sealed rows. Missing/incorrect keys or corrupt content fail startup.
Migration cost grows with document volume. Do not downgrade the binary
against a migrated database; restore the matching pre-upgrade snapshot
only after reviewing any later business changes.

This is document-content encryption, not whole-database encryption.
Metadata, filenames, hashes and other business records remain readable.
Old database backups, WAL files and filesystem snapshots may retain
plaintext; protect, retire and review them under a separate retention
plan. Backups contain sensitive material and key credentials, so encrypt
offsite copies and restrict access. PDF validation is not malware scanning.
No production migration or key rotation is performed by this PR.
