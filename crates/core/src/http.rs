//! Shared HTTP client defaults: User-Agent, explicit timeouts, OS trust store (`PlatformVerifier`),
//! and proxy env support (`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, Once};
use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig};

/// Default timeout for API requests (10 seconds).
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a server may take to start its answer. Without it a silent one would block a scan.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

static CRYPTO_PROVIDER_INIT: Once = Once::new();

#[allow(deprecated)]
fn ensure_crypto_provider() {
    // Use `ring` to keep pure-Cargo builds free of external `cmake`/`aws-lc-sys` toolchains.
    CRYPTO_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Return the User-Agent string sent on outbound HTTP requests.
pub fn user_agent() -> String {
    format!("ward/{}", env!("CARGO_PKG_VERSION"))
}

/// Resolve a proxy from standard environment variables (`ALL_PROXY`, `HTTPS_PROXY`,
/// `HTTP_PROXY` and lowercase variants) while honoring `NO_PROXY` / `no_proxy`.
pub fn proxy_from_env() -> Option<ureq::Proxy> {
    ureq::Proxy::try_from_env()
}

/// Build a configured synchronous HTTP agent (`ureq` 3.x) with explicit timeouts,
/// native OS certificate verification (`RootCerts::PlatformVerifier`, respecting
/// `SSL_CERT_FILE` / `SSL_CERT_DIR`), and proxy auto-detection from environment variables.
pub fn build_agent(timeout: Duration) -> ureq::Agent {
    ensure_crypto_provider();
    let tls_config = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .timeout_connect(Some(HTTP_TIMEOUT))
        .timeout_recv_response(Some(RESPONSE_TIMEOUT))
        .timeout_recv_body(Some(timeout))
        .timeout_send_body(Some(HTTP_TIMEOUT))
        .user_agent(user_agent())
        .tls_config(tls_config)
        .proxy(proxy_from_env())
        // Every parallel worker keeps its connection between requests.
        .max_idle_connections(concurrency().max(10))
        .max_idle_connections_per_host(concurrency().max(3))
        .build()
        .into()
}

/// Maximum attempts for a transient failure (first try plus retries).
pub const MAX_ATTEMPTS: u32 = 4;

const BACKOFF_BASE_MS: u64 = 400;
const DEFAULT_CONCURRENCY: usize = 8;

/// Return `true` for failures worth retrying: network errors, timeouts, and the
/// throttling/overload statuses 408, 425, 429, 500, 502, 503 and 504.
pub fn is_transient(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::StatusCode(code) => matches!(code, 408 | 425 | 429 | 500 | 502 | 503 | 504),
        ureq::Error::Io(_)
        | ureq::Error::Timeout(_)
        | ureq::Error::ConnectionFailed
        | ureq::Error::HostNotFound => true,
        _ => false,
    }
}

fn backoff(attempt: u32) -> Duration {
    let exp = BACKOFF_BASE_MS << attempt.min(6);
    // Cheap jitter from the clock so parallel workers do not retry in lockstep.
    let jitter = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()) % (BACKOFF_BASE_MS / 2));
    Duration::from_millis(exp + jitter)
}

/// Run `request` and retry transient failures with exponential backoff and jitter.
///
/// Permanent errors (for example 400 or 404) are returned immediately.
pub fn with_retry<T>(
    mut request: impl FnMut() -> Result<T, ureq::Error>,
) -> Result<T, ureq::Error> {
    let mut attempt = 0;
    loop {
        match request() {
            Ok(value) => return Ok(value),
            Err(err) if attempt + 1 < MAX_ATTEMPTS && is_transient(&err) => {
                std::thread::sleep(backoff(attempt));
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Number of parallel workers for network fan-out (`WARD_CONCURRENCY`, default 8, max 64).
pub fn concurrency() -> usize {
    std::env::var("WARD_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(DEFAULT_CONCURRENCY, |n| n.clamp(1, 64))
}

/// Map `f` over `items` on a bounded pool of scoped threads, preserving input order.
pub fn parallel_map<I, O>(items: &[I], f: impl Fn(&I) -> O + Sync) -> Vec<O>
where
    I: Sync,
    O: Send,
{
    let workers = concurrency().min(items.len());
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, O)>> = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(idx) else { break };
                    let out = f(item);
                    results
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((idx, out));
                }
            });
        }
    });
    let mut out = results
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    out.sort_by_key(|(idx, _)| *idx);
    out.into_iter().map(|(_, v)| v).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_transient_errors() {
        assert!(is_transient(&ureq::Error::StatusCode(429)));
        assert!(is_transient(&ureq::Error::StatusCode(503)));
        assert!(is_transient(&ureq::Error::ConnectionFailed));
        assert!(!is_transient(&ureq::Error::StatusCode(404)));
        assert!(!is_transient(&ureq::Error::StatusCode(400)));
    }

    #[test]
    fn an_agent_keeps_one_idle_connection_per_worker() {
        let agent = build_agent(HTTP_TIMEOUT);
        assert!(agent.config().max_idle_connections() >= concurrency());
        assert!(agent.config().max_idle_connections_per_host() >= concurrency());
    }

    #[test]
    fn a_silent_server_does_not_block_forever() {
        let timeouts = build_agent(HTTP_TIMEOUT).config().timeouts();
        assert_eq!(timeouts.recv_response, Some(RESPONSE_TIMEOUT));
    }

    #[test]
    fn retries_transient_then_succeeds() {
        let mut calls = 0;
        let out = with_retry(|| {
            calls += 1;
            if calls < 3 {
                Err(ureq::Error::StatusCode(503))
            } else {
                Ok(calls)
            }
        });
        assert_eq!(out.expect("succeeds"), 3);
    }

    #[test]
    fn permanent_error_is_not_retried() {
        let mut calls = 0;
        let out: Result<(), _> = with_retry(|| {
            calls += 1;
            Err(ureq::Error::StatusCode(404))
        });
        assert!(out.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn gives_up_after_max_attempts() {
        let mut calls = 0;
        let out: Result<(), _> = with_retry(|| {
            calls += 1;
            Err(ureq::Error::StatusCode(503))
        });
        assert!(out.is_err());
        assert_eq!(calls, MAX_ATTEMPTS);
    }

    #[test]
    fn parallel_map_preserves_order() {
        let items: Vec<u32> = (0..200).collect();
        let out = parallel_map(&items, |n| n * 2);
        assert_eq!(out, items.iter().map(|n| n * 2).collect::<Vec<_>>());
    }
}
