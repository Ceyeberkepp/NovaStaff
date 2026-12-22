# Release verification

Run the same preflight as GitHub CI from a development checkout:

```sh
bash scripts/verify-release.sh
```

The command checks deployment shell syntax without executing installation or update scripts, discovers and runs the temporary-directory Python backup regression tests, runs Rust tests with Cargo.lock enforced, and compiles the optimized Rust binary. It fails if any gate fails or no backup tests are discovered. Rust stable, Python 3 and Bash must already be installed.

It does not update the active NovaStaff service, inspect the production database or validate actual external SMTP, broker integrations or payment services.

Before deploying a change, verify the complete proposed integration branch (not just individual stacked pull requests), review the results, and confirm a recent backup and recovery plan. The CI check complements rather than replaces a separate authenticated workflow smoke test and production-readiness review.
