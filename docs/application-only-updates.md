# Updating an existing NovaStaff LXC installation

Run `bash scripts/update.sh` as root from the existing repository (or supply a full reviewed commit SHA from main). Fetch the updater into the repository first without replacing local settings. If an old untracked Cargo.lock blocks the initial git pull, move it to a private backup before pulling.

Requirements: Git, Rust/Cargo in /root/.cargo, sqlite3, systemd, curl, flock, sufficient free space, and an active NovaStaff installation using /usr/local/bin/novastaff and /var/lib/novastaff.

The updater builds and tests a separate checkout with locked dependencies, so routine updates do not overwrite local source edits or a locally generated lockfile. It does not invoke install-lxc.sh, change Nginx, replace the systemd unit, regenerate certificates, or change credentials. The live application remains running during compilation.

A short maintenance window is required after compilation. The service is stopped while a private copy of the data directory, prior binary and credentials is taken; the copy is checked for SQLite integrity. Checkpoints contain sensitive business data and credentials and must remain root-only; encrypt any offsite copy. Keep the matching checkpoint and test recovery separately. The service restarts with the new binary only after the checkpoint succeeds.

The updater checks local process and login behavior. It does not claim that public HTTPS, SMTP, API/webhook delivery, payroll, or database recovery work. Verify those independently before resuming operations. If startup or the local check fails after installing the binary, the service stops and prints the checkpoint path. Do not automatically restore old database files: review external effects, preserve the failed release's data, and plan an explicit recovery.
