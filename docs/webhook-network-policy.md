# Webhook network policy

The address validator rejects private, loopback, link-local, shared, documentation, multicast and selected special-purpose ranges. A mixed safe/unsafe DNS response is rejected completely. Only port 443 is accepted. No resolver or HTTP client is enabled by this module.

A future worker must resolve the configured hostname using a bounded resolver, validate all answers, connect exclusively to an approved pinned address without a second lookup, verify TLS against the original hostname, disable redirects and proxies, enforce time/body limits and use independent firewall egress restrictions. Verify destination ownership and tenant authorization before enabling delivery. The conservative address filter is not a substitute for deployment network policy, including protection against organization-specific public-address routing.

Unit tests cover common unsafe addresses, mixed answers and incorrect ports; run cargo test --locked before integration.
