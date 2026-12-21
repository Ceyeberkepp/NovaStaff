# NovaStaff native broker API v1

Disabled by default. Enable NOVASTAFF_BROKER_API=1 only after building and testing the application, confirming HTTPS-only reverse-proxy access and configuring proxy request limits (including unauthenticated clients). Do not expose the internal service directly. The API does not use browser cookies, accepts no cross-origin browser requests and has no third-party API dependency.

An administrator creates a credential bound to one existing broker/client company and one scope. Credentials contain 256 random bits and are displayed once. Only their SHA-256 digests persist. They expire after 90 days and can be immediately revoked; rotate by issuing a replacement and revoking the old credential. Keep credentials out of URLs, scripts committed to Git, logs and support tickets. Use the Authorization: Bearer header over TLS. No API credential can log into the administrator workspace.

## Endpoints

| Method | Path | Scope |
| --- | --- | --- |
| GET | /api/v1/broker/jobs?after=0 | jobs:read |
| POST | /api/v1/broker/requests | requests:write |
| GET | /api/v1/broker/requests/{id} | requests:write |

Jobs: returns company-specific internal job identifiers, titles, states and engagement models, including unpublished jobs. Issue this scope only if the company is authorized to see those records. At most 50 records per response, with next_after for pagination (null at the end).

Requests: accepts application/json, maximum request body 8192 bytes, for example:

    {
      "external_ref": "REQ-101",
      "title": "Field technician",
      "state": "GA",
      "model": "W-2",
      "openings": 2,
      "description": "Synthetic staffing requirements only"
    }

States GA, TN, AL and FL are accepted. Engagement models W-2, 1099, C2C and Direct hire are requested models only, not classification or legal approval. The external reference is unique within the company. Repeating the same normalized content returns the existing receipt (200); new intake returns 201; conflicting content returns 409. A receipt contains the request ID, external reference, current status and linked internal job ID (null until conversion). No candidate, tax, wage or identity-document data should be submitted. Unknown JSON fields are rejected.

API requests are staged separately from browser-portal requisitions and displayed in the administrator's Native broker API section. Staff manually review and accept or decline. Accepted records must be explicitly converted to one unpublished internal job; the requirements and openings remain attached to the intake record. Conversion does not create a placement, authorize work or publish a job.

## Controls

- Company scope is derived from the credential, never from a client-supplied company ID.
- A machine credential is limited to 60 authenticated requests per UTC minute; at most 16 API requests are concurrently processed per process. Authentication and quota happen before request parsing; credential state is rechecked at data access.
- 401 invalid/expired/revoked credential, 403 wrong scope, 404 unknown or other-company request, 409 conflicting reference, 429 request limit, 503 disabled/unavailable.
- Request/response data is not cached. Ensure the proxy never logs Authorization, cookies or bodies. Configure independent proxy limits for password/token guessing and unauthenticated traffic.
- Revocation blocks subsequent authorization; an operation already executing may complete. Use a single shared SQLite database for consistent credentials and rate counters.

Before enabling, run the full Rust test suite and HTTP integration tests for authentication, wrong scopes, credential expiry/revocation, cross-company IDs, rate control, disabled mode, body limits, idempotency and atomic review/conversion. Use synthetic data only.
