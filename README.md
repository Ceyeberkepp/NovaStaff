<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo-light.svg" width="560" alt="NovaStaff">
  </picture>
</p>

# NovaStaff

**Recruitment & Workforce Management Platform**
Integrated staffing operations for broker/MSP and direct-client recruitment, W-2, properly classified 1099, C2C and direct hire. Georgia headquarters; TN, AL and FL assignments subject to verified compliance.

## Development only
Install stable Rust and run `cargo run`. Open http://127.0.0.1:8080 locally. Run `cargo test` for schema and escaping tests. This is an unauthenticated local prototype. Do not expose it to a network or enter real applicant data. The repository is public; never commit credentials or business records.

## Roadmap
- [x] Initial persistent company, requisition, candidate, submission and pending placement workflow.
- [ ] Authentication, role permissions, CSRF protection, HTTPS, audit trails, secure document storage and backups.
- [ ] Broker and client agreements, contacts, requisition import, rates, assignment dates and candidate portals.
- [ ] Human-reviewed worker classification, multistate registration evidence, insurance and onboarding.
- [ ] Timesheet approval, payroll-provider integration, invoice generation, payment reconciliation, ledger and reporting.
- [ ] AI-assisted skills matching with human review, authorized broker integrations, notifications and mobile interface.
- [ ] Secure one-click installer and upgrade/restore tests.

No production payroll, automated employment decisions, tax filing or E-Verify integration is implemented. Compliance rules must be verified before production use.
