//! Single-use outbound HTTPS transport. Not scheduled or exposed as a route.
use super::approved_addresses;
use reqwest::{dns::{Addrs, Name, Resolve, Resolving}, Client, Url};
use std::{io, net::{SocketAddr, ToSocketAddrs}, sync::Arc, time::{Duration, Instant}};
use tokio::{sync::Semaphore, time::timeout};

const DNS_LIMIT: Duration = Duration::from_secs(5);
const REQUEST_LIMIT: Duration = Duration::from_secs(15);
const PLAN_LIMIT: Duration = Duration::from_secs(30);
static DNS_SLOTS: Semaphore = Semaphore::const_new(8);

#[derive(Debug, PartialEq, Eq)]
pub enum PrepareError { Rejected, DnsUnavailable, ClientUnavailable }

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    NotSent,
    Delivered(u16),
    PermanentFailure(u16),
    // Once a request is attempted, a lost response or server error
    // cannot prove that the recipient did not process it.
    Uncertain(Option<u16>),
}

// No fallback resolver exists. Even an unexpected hostname fails closed.
struct PinnedResolver { host: String, address: SocketAddr }
impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let address = (name.as_str() == self.host.as_str()).then_some(self.address);
        Box::pin(async move {
            match address {
                Some(a) => Ok(Box::new(std::iter::once(a)) as Addrs),
                None => Err(Box::new(io::Error::new(io::ErrorKind::PermissionDenied,
                    "hostname not pinned")) as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

fn strict_url(raw: &str) -> Option<(Url, String)> {
    if !crate::webhook_destinations::destination(raw) { return None; }
    let host = raw.strip_prefix("https://")?.split_once('/')?.0;
    let url = Url::parse(raw).ok()?;
    // Fail closed if the HTTP parser changes the validated name or URL.
    if url.host_str()? != host || url.as_str() != raw || url.port_or_known_default() != Some(443) {
        return None;
    }
    Some((url, host.to_owned()))
}

pub struct PreparedDelivery { url: Url, client: Client, prepared: Instant }

/// Caller must verify tenant authorization and endpoint ownership before DNS.
/// Blocking OS resolution is concurrency-capped; timeout does not cancel the
/// resolver thread, so its permit remains held until the lookup actually exits.
pub async fn prepare(raw: &str) -> Result<PreparedDelivery, PrepareError> {
    let (url, host) = strict_url(raw).ok_or(PrepareError::Rejected)?;
    let permit = DNS_SLOTS.try_acquire().map_err(|_| PrepareError::DnsUnavailable)?;
    let absolute = format!("{host}.");
    let lookup = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        (absolute.as_str(), 443).to_socket_addrs()
            .map(|answers| answers.take(33).collect::<Vec<_>>())
    });
    let answers = timeout(DNS_LIMIT, lookup).await
        .map_err(|_| PrepareError::DnsUnavailable)?
        .map_err(|_| PrepareError::DnsUnavailable)?
        .map_err(|_| PrepareError::DnsUnavailable)?;
    let approved = approved_addresses(&answers).ok_or(PrepareError::Rejected)?;
    let address = approved[0];
    let client = Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .dns_resolver(Arc::new(PinnedResolver { host, address }))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .http1_only()
        .pool_max_idle_per_host(0)
        .connect_timeout(DNS_LIMIT)
        .timeout(REQUEST_LIMIT)
        .build().map_err(|_| PrepareError::ClientUnavailable)?;
    Ok(PreparedDelivery { url, client, prepared: Instant::now() })
}

fn classify(code: u16) -> Outcome {
    match code {
        200..=299 => Outcome::Delivered(code),
        300..=399 | 400..=407 | 409..=428 | 430..=499 => Outcome::PermanentFailure(code),
        _ => Outcome::Uncertain(Some(code)),
    }
}

impl PreparedDelivery {
    /// Manual proof request only. Never sends the challenge token, credentials or job data.
    pub async fn verify_endpoint(self, expected: &str, authorize: impl FnOnce() -> bool) -> bool {
        if expected.len()!=64 || !expected.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
           || self.prepared.elapsed()>=PLAN_LIMIT || !authorize() || self.prepared.elapsed()>=PLAN_LIMIT {return false}
        let response=self.client.get(self.url)
            .header("Cache-Control","no-cache, no-store")
            .header("Connection","close")
            .send().await;
        let Ok(response)=response else{return false};
        if response.status().as_u16()!=200{return false}
        let values=response.headers().get_all("X-NovaStaff-Verification");
        let mut tokens=values.iter();
        matches!(tokens.next(),Some(value) if value.as_bytes()==expected.as_bytes()) && tokens.next().is_none()
    }

    /// Consumes the plan so every attempt resolves and validates its own address.
    /// authorize must recheck reservation, destination revision, secret version,
    /// tenant ownership and deployment egress policy immediately before dispatch.
    /// The caller must persist the outcome; this transport never retries.
    pub async fn send(self, delivery_id: i64, secret: &[u8; 32], body: Vec<u8>,
                      authorize: impl FnOnce() -> bool) -> Outcome {
        if self.prepared.elapsed() >= PLAN_LIMIT || !authorize() {
            return Outcome::NotSent;
        }
        let timestamp = chrono::Utc::now().timestamp();
        let Some(signature) = crate::webhook_signing::sign(secret, timestamp, delivery_id, &body)
            else { return Outcome::NotSent; };
        // Check again after authorization/signing before starting any request.
        if self.prepared.elapsed() >= PLAN_LIMIT { return Outcome::NotSent; }
        let result = self.client.post(self.url)
            .header("Content-Type", "application/json")
            .header("X-NovaStaff-Delivery", delivery_id.to_string())
            .header("X-NovaStaff-Timestamp", timestamp.to_string())
            .header("X-NovaStaff-Signature", signature)
            .header("Connection", "close")
            .body(body)
            .send().await;
        match result {
            // Never read or log the untrusted response body.
            Ok(response) => classify(response.status().as_u16()),
            Err(_) => Outcome::Uncertain(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn url_rechecked() {
        assert!(strict_url("https://hooks.example.com/v1/events").is_some());
        for raw in ["https://127.0.0.1/x", "https://x.com:443/x",
            "https://x.com/x?token=secret", "https://x.com/../x",
            "https://X.COM/x", "https://x.com/%2f"] {
            assert!(strict_url(raw).is_none(), "{raw}");
        }
    }
    #[tokio::test]
    async fn resolver_never_falls_back() {
        let address = "8.8.8.8:443".parse().unwrap();
        let resolver = PinnedResolver { host: "hooks.example.com".into(), address };
        let mut approved = resolver.resolve("hooks.example.com".parse().unwrap()).await.unwrap();
        assert_eq!(approved.next(), Some(address));
        assert_eq!(approved.next(), None);
        assert!(resolver.resolve("other.example.com".parse().unwrap()).await.is_err());
    }
    #[test]
    fn no_ambiguous_retry() {
        assert_eq!(classify(204), Outcome::Delivered(204));
        assert_eq!(classify(302), Outcome::PermanentFailure(302));
        assert_eq!(classify(401), Outcome::PermanentFailure(401));
        for code in [408, 429, 500, 503] {
            assert_eq!(classify(code), Outcome::Uncertain(Some(code)));
        }
    }
    #[tokio::test]
    async fn denied_plan_does_not_send() {
        let prepared = PreparedDelivery {
            url: Url::parse("https://hooks.example.com/v1").unwrap(),
            client: Client::builder().no_proxy().build().unwrap(),
            prepared: Instant::now(),
        };
        assert_eq!(prepared.send(1, &[7; 32], b"{}".to_vec(), || false).await, Outcome::NotSent);
    }
}
