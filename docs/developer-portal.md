# NovaStaff developer portal

The administrator workspace includes the Developer portal section with documentation, credential inventory and authenticated API usage. Company portal users can open Developer portal to view the same documentation and their own company's credential metadata and usage. The existing session and MFA access controls apply. They cannot manage credentials, view raw credentials, inspect other companies or change server settings.

The downloadable OpenAPI 3.0.3 document describes the three native API v1 operations. Use it in a client-side API tool with a synthetic payload and an independently issued test credential; the portal itself never submits requests or exposes credentials.

Usage is a best-effort operational summary grouped by UTC day, credential ID, fixed endpoint name and HTTP response class. The last seven UTC days are displayed; older counters are pruned to a 30-day window during subsequent recording. No raw URL, IP, request, response, token or candidate information is stored. Rejected authentication and rate-limit failures before successful credential authorization are excluded. A database error can prevent counting a request. These counters are not a security log or invoice basis.

Before activation, run the complete build and application tests, including authenticated administrator and company portal access, denial of candidate and other-company sessions, OpenAPI download, HTTP response counters and rate limits. No production configuration is changed by this feature.
