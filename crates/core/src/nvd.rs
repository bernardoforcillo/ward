//! Optional NVD 2.0 CVSS enrichment (off by default, because NVD allows only a few requests).

use std::collections::VecDeque;
use std::env;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::{self, HTTP_TIMEOUT};

/// NVD 2.0 CVE REST API endpoint.
pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// Rolling window of NVD's public request limits.
const WINDOW: Duration = Duration::from_secs(30);

/// Requests NVD allows in one window without an API key.
const REQUESTS_WITHOUT_KEY: usize = 5;

/// Requests NVD allows in one window with an API key.
const REQUESTS_WITH_KEY: usize = 50;

/// How long a scan asks NVD at most, unless `WARD_NVD_MAX_MINUTES` says otherwise.
const DEFAULT_MAX_MINUTES: u64 = 10;

/// Attempts for one CVE.
const ATTEMPTS: u32 = 3;

/// CVEs in a row without a usable answer after which NVD counts as unavailable.
const MAX_FAILURES: u32 = 3;

/// Highest CVSS base scores that a source states for one CVE, by CVSS version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CvssScores {
    /// CVSS v3.0 or v3.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v3: Option<f64>,
    /// CVSS v4.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v4: Option<f64>,
    /// CVSS v2.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v2: Option<f64>,
}

impl CvssScores {
    /// Take a score of the CVSS `version`, unless a higher one is known. A score without a known
    /// version, or outside of the scale, says nothing.
    pub fn add(&mut self, version: &str, score: f64) {
        let slot = match version.split('.').next() {
            Some("4") => &mut self.v4,
            Some("3") => &mut self.v3,
            Some("2") => &mut self.v2,
            _ => return,
        };
        if (0.0..=10.0).contains(&score) {
            *slot = Some(slot.map_or(score, |known| known.max(score)));
        }
    }

    /// Whether there is a v3 or v4 score. A v2 score alone does not show how severe the CVE is by
    /// the current scales, which also have a critical level.
    pub fn is_current(&self) -> bool {
        self.v3.is_some() || self.v4.is_some()
    }
}

/// Read the scores of one CVE from an NVD 2.0 response, or `None` when it is no such response.
///
/// NVD lists its own score next to those of others, in any order. The highest of a version counts.
/// A CVE that NVD does not know, or has not scored, has no scores.
pub fn scores_from_nvd(payload: &Value) -> Option<CvssScores> {
    let mut scores = CvssScores::default();
    let Some(found) = payload.get("vulnerabilities")?.as_array()?.first() else {
        return Some(scores);
    };
    let metrics = &found.get("cve")?["metrics"];
    for (key, version) in [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ] {
        for metric in metrics[key].as_array().into_iter().flatten() {
            if let Some(score) = metric["cvssData"]["baseScore"].as_f64() {
                scores.add(version, score);
            }
        }
    }
    Some(scores)
}

/// How often and how long to ask.
#[derive(Debug, Clone, Copy)]
struct Limits {
    requests: usize,
    window: Duration,
    /// Time for all lookups together.
    budget: Duration,
    /// Pause before the second attempt after an error; it doubles after each.
    pause: Duration,
}

enum Reply {
    Scores(CvssScores),
    /// Too many requests, with the pause the service asks for.
    Throttled(Option<Duration>),
    /// An error that may pass.
    Failed,
    /// An error that stays for this CVE.
    Refused,
    BadKey,
}

/// Asks NVD one CVE after the other, within its request limits and a time limit for the whole scan.
pub struct NvdClient {
    agent: ureq::Agent,
    url: String,
    api_key: Option<String>,
    limits: Limits,
    /// When the last requests were answered, oldest first.
    sent: VecDeque<Instant>,
    spent: Duration,
    failures: u32,
    stopped: Option<String>,
}

impl Default for NvdClient {
    fn default() -> Self {
        let api_key = env::var("NVD_API_KEY")
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        let minutes = env::var("WARD_NVD_MAX_MINUTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map_or(DEFAULT_MAX_MINUTES, |n| n.clamp(1, 24 * 60));
        let limits = Limits {
            requests: if api_key.is_some() {
                REQUESTS_WITH_KEY
            } else {
                REQUESTS_WITHOUT_KEY
            },
            window: WINDOW,
            budget: Duration::from_secs(minutes * 60),
            pause: Duration::from_secs(1),
        };
        Self::new(NVD_URL, api_key, limits)
    }
}

impl NvdClient {
    fn new(url: &str, api_key: Option<String>, limits: Limits) -> Self {
        Self {
            agent: http::build_agent(HTTP_TIMEOUT),
            url: url.to_string(),
            api_key,
            limits,
            sent: VecDeque::new(),
            spent: Duration::ZERO,
            failures: 0,
            stopped: None,
        }
    }

    /// Why no more CVEs are asked for, if so.
    pub fn stopped(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    /// What to tell the user before asking for `cves` CVEs, when the request limit makes it take long.
    pub fn expectation(&self, cves: usize) -> Option<String> {
        let Limits {
            requests,
            window,
            budget,
            ..
        } = self.limits;
        if cves <= requests || self.stopped.is_some() {
            return None;
        }
        let windows = u32::try_from((cves - 1) / requests).unwrap_or(u32::MAX);
        let least = window.saturating_mul(windows);
        let left = budget.saturating_sub(self.spent);
        let mut text = format!(
            "Looking up {cves} CVE(s) at NVD, which allows {requests} requests in {} seconds {} an API key: about {}.",
            window.as_secs(),
            if self.api_key.is_some() {
                "with"
            } else {
                "without"
            },
            duration_text(least),
        );
        if least > left {
            text.push_str(&format!(
                " Ward stops after {} and names what is missing; WARD_NVD_MAX_MINUTES changes that.",
                duration_text(left)
            ));
        }
        if self.api_key.is_none() {
            text.push_str(" An API key in NVD_API_KEY makes it faster.");
        }
        Some(text)
    }

    /// Look up one CVE. `None` means that there is no answer, not that there is no score.
    pub fn lookup(&mut self, cve_id: &str) -> Option<CvssScores> {
        if self.stopped.is_some() {
            return None;
        }
        let start = Instant::now();
        let left = self.limits.budget.saturating_sub(self.spent);
        let scores = self.attempt(cve_id, start, left);
        self.spent += start.elapsed();
        scores
    }

    fn attempt(&mut self, cve_id: &str, start: Instant, left: Duration) -> Option<CvssScores> {
        let mut throttled = false;
        for attempt in 0..ATTEMPTS {
            self.wait(self.until_free_slot(), start, left)?;
            let reply = self.request(cve_id);
            // The time of the answer: the request reached NVD before.
            self.sent.push_back(Instant::now());
            while self.sent.len() > self.limits.requests {
                self.sent.pop_front();
            }
            let pause = match reply {
                Reply::Scores(scores) => {
                    self.failures = 0;
                    return Some(scores);
                }
                Reply::Refused => return None,
                Reply::BadKey => {
                    self.stopped = Some("NVD does not accept the key in NVD_API_KEY".to_string());
                    return None;
                }
                Reply::Throttled(asked) => {
                    throttled = true;
                    asked.unwrap_or(self.limits.window)
                }
                Reply::Failed => self.limits.pause.saturating_mul(1 << attempt),
            };
            if attempt + 1 < ATTEMPTS {
                self.wait(pause, start, left)?;
            }
        }
        self.failures += 1;
        if throttled {
            self.stopped = Some("NVD kept refusing requests as too many".to_string());
        } else if self.failures >= MAX_FAILURES {
            self.stopped = Some("NVD did not answer".to_string());
        }
        None
    }

    /// Time until another request keeps the limit.
    fn until_free_slot(&self) -> Duration {
        match self.sent.front() {
            Some(oldest) if self.sent.len() >= self.limits.requests => {
                self.limits.window.saturating_sub(oldest.elapsed())
            }
            _ => Duration::ZERO,
        }
    }

    /// Sleep, or stop asking when the time limit does not allow it.
    fn wait(&mut self, pause: Duration, start: Instant, left: Duration) -> Option<()> {
        if start.elapsed().saturating_add(pause) >= left {
            self.stopped = Some(format!(
                "the time limit of {} for NVD was reached (WARD_NVD_MAX_MINUTES)",
                duration_text(self.limits.budget)
            ));
            return None;
        }
        std::thread::sleep(pause);
        Some(())
    }

    fn request(&self, cve_id: &str) -> Reply {
        let mut request = self
            .agent
            .get(&self.url)
            .query("cveId", cve_id)
            .config()
            .http_status_as_error(false)
            .timeout_global(Some(WINDOW))
            .build();
        if let Some(key) = &self.api_key {
            request = request.header("apiKey", key);
        }
        let Ok(mut response) = request.call() else {
            return Reply::Failed;
        };
        let header = |name: &str| response.headers().get(name)?.to_str().ok();
        match response.status().as_u16() {
            200 => {}
            403 | 429 | 503 => {
                return Reply::Throttled(
                    header("retry-after").and_then(|v| retry_after(v, Timestamp::now())),
                );
            }
            404 if header("message").is_some_and(|m| m.to_ascii_lowercase().contains("apikey")) => {
                return Reply::BadKey;
            }
            408 | 425 | 500..=599 => return Reply::Failed,
            _ => return Reply::Refused,
        }
        response
            .body_mut()
            .read_json()
            .ok()
            .and_then(|payload: Value| scores_from_nvd(&payload))
            .map_or(Reply::Failed, Reply::Scores)
    }
}

/// The pause of a `Retry-After` header: seconds or a date.
fn retry_after(value: &str, now: Timestamp) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse() {
        return Some(Duration::from_secs(seconds));
    }
    let date = jiff::fmt::rfc2822::parse(value).ok()?.timestamp();
    Some(Duration::try_from(date.duration_since(now)).unwrap_or(Duration::ZERO))
}

fn duration_text(time: Duration) -> String {
    match time.as_secs() {
        seconds @ 0..60 => format!("{seconds} seconds"),
        seconds => format!("{} minutes", seconds.div_ceil(60)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use super::*;
    use serde_json::json;

    /// Metrics of real NVD answers of 2026-12-23, shortened.
    fn real(metrics: Value) -> Value {
        json!({"totalResults": 1, "vulnerabilities": [{"cve": {"metrics": metrics}}]})
    }

    fn metric(kind: &str, source: &str, version: &str, score: f64) -> Value {
        json!({"source": source, "type": kind, "cvssData": {"version": version, "baseScore": score}})
    }

    #[test]
    fn the_highest_score_of_each_version_counts() {
        let github = "security-advisories@github.com";
        // CVE-2024-23334: the score of GitHub comes before the one of NVD.
        let scores = scores_from_nvd(&real(json!({"cvssMetricV31": [
            metric("Secondary", github, "3.1", 5.9),
            metric("Primary", "nvd@nist.gov", "3.1", 7.5),
        ]})));
        let v3 = |score| CvssScores {
            v3: Some(score),
            ..CvssScores::default()
        };
        assert_eq!(scores, Some(v3(7.5)));
        // CVE-2024-52303.
        let scores = scores_from_nvd(&real(json!({
            "cvssMetricV40": [metric("Secondary", github, "4.0", 8.7)],
            "cvssMetricV31": [metric("Secondary", "134c704f-9b21-4f2e-91b3-4a467353bcc0", "3.1", 7.5)],
        })));
        let expected = CvssScores {
            v4: Some(8.7),
            ..v3(7.5)
        };
        assert_eq!(scores, Some(expected));
        // CVE-2014-0474 has only a v2 score.
        let scores = scores_from_nvd(&real(json!({"cvssMetricV2": [
            metric("Primary", "nvd@nist.gov", "2.0", 10.0)]})))
        .expect("scores");
        assert_eq!((scores.v2, scores.v3), (Some(10.0), None));
        assert!(!scores.is_current());
        // CVE-2099-99999 is unknown, which is an answer. Something else is none.
        let unknown = json!({"totalResults": 0, "vulnerabilities": []});
        assert_eq!(scores_from_nvd(&unknown), Some(CvssScores::default()));
        assert_eq!(scores_from_nvd(&json!({"error": "busy"})), None);
        assert_eq!(scores_from_nvd(&json!([])), None);
    }

    /// Serve `replies`, the last one again and again. Returns the address and when requests came.
    fn serve(replies: Vec<String>) -> (String, Arc<Mutex<Vec<Instant>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let url = format!("http://{}/", listener.local_addr().expect("address"));
        let times = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&times);
        std::thread::spawn(move || {
            let mut replies = replies.into_iter().peekable();
            let mut reply = String::new();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                seen.lock().expect("times").push(Instant::now());
                let lines = BufReader::new(&stream).lines();
                for line in lines.map_while(std::io::Result::ok) {
                    if line.is_empty() {
                        break;
                    }
                }
                reply = replies.next().unwrap_or(reply);
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        (url, times)
    }

    fn http(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn found() -> String {
        let metrics = json!({"cvssMetricV31": [metric("Primary", "nvd@nist.gov", "3.1", 7.5)]});
        http("200 OK", &real(metrics).to_string())
    }

    /// A client for a local stand-in, never through a proxy of the environment.
    fn client(url: &str, requests: usize, window: u64, budget: u64) -> NvdClient {
        let limits = Limits {
            requests,
            window: Duration::from_millis(window),
            budget: Duration::from_millis(budget),
            pause: Duration::from_millis(1),
        };
        let mut client = NvdClient::new(url, None, limits);
        client.agent = ureq::Agent::config_builder().proxy(None).build().into();
        client
    }

    #[test]
    fn requests_keep_the_limit_of_a_rolling_window() {
        let (url, times) = serve(vec![found()]);
        let mut client = client(&url, 2, 150, 60_000);
        for n in 0..5 {
            assert_eq!(
                client.lookup("CVE-2024-0001").and_then(|s| s.v3),
                Some(7.5),
                "{n}"
            );
        }
        let times = times.lock().unwrap();
        assert_eq!(times.len(), 5);
        for three in times.windows(3) {
            assert!(
                three[2] - three[0] >= Duration::from_millis(150),
                "{times:?}"
            );
        }
    }

    #[test]
    fn a_refusal_is_waited_out_as_long_as_the_service_asks() {
        let busy = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        let (url, times) = serve(vec![busy.to_string(), http("403 Forbidden", ""), found()]);
        let mut client = client(&url, 5, 100, 60_000);
        assert_eq!(client.lookup("CVE-2024-0001").and_then(|s| s.v3), Some(7.5));
        let times = times.lock().unwrap();
        assert!(times[1] - times[0] >= Duration::from_secs(1));
        // Without the header the rest of the window has to pass.
        assert!(times[2] - times[1] >= Duration::from_millis(100));
        assert!(client.stopped().is_none());
    }

    #[test]
    fn a_service_that_does_not_help_is_not_asked_for_every_cve() {
        let long = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 18446744073709551615\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        let bad_key = "HTTP/1.1 404 Not Found\r\nmessage: Invalid apiKey.\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        for (reply, asked, reason) in [
            (long.to_string(), 1, "time limit"),
            (http("403 Forbidden", ""), 3, "too many"),
            (http("500 Oops", ""), 9, "did not answer"),
            // An error page with a good status is no answer either.
            (http("200 OK", "<html>"), 9, "did not answer"),
            (bad_key.to_string(), 1, "NVD_API_KEY"),
        ] {
            let (url, times) = serve(vec![reply]);
            let mut client = client(&url, 100, 5, 30_000);
            for _ in 0..20 {
                assert_eq!(client.lookup("CVE-2024-0001"), None);
            }
            assert_eq!(times.lock().unwrap().len(), asked, "{reason}");
            assert!(
                client.stopped().is_some_and(|r| r.contains(reason)),
                "{reason}"
            );
        }
    }

    #[test]
    fn the_time_limit_ends_the_lookups() {
        let (url, times) = serve(vec![found()]);
        let mut client = client(&url, 1, 400, 600);
        let start = Instant::now();
        let answers: Vec<_> = (0..50).map(|_| client.lookup("CVE-2024-0001")).collect();
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(answers.iter().flatten().count(), 2);
        assert_eq!(times.lock().unwrap().len(), 2);
    }

    #[test]
    fn the_expected_duration_is_stated_when_it_is_long() {
        let mut client = client("http://127.0.0.1:1/", 5, 30_000, 600_000);
        assert_eq!(client.expectation(5), None);
        let text = client.expectation(55).expect("text");
        assert!(text.contains("55 CVE(s)"), "{text}");
        assert!(text.contains("about 5 minutes"), "{text}");
        assert!(!text.contains("stops after"), "{text}");
        let text = client.expectation(500).expect("text");
        assert!(text.contains("stops after 10 minutes"), "{text}");
        client.stopped = Some("x".to_string());
        assert_eq!(client.expectation(55), None);
    }

    #[test]
    fn a_retry_after_header_has_seconds_or_a_date() {
        let now: Timestamp = "2026-12-23T07:00:00Z".parse().unwrap();
        let after = |text| retry_after(text, now).map(|d| d.as_secs());
        assert_eq!(after(" 12"), Some(12));
        assert_eq!(after("Wed, 23 Dec 2026 07:00:20 GMT"), Some(20));
        assert_eq!(after("Wed, 23 Dec 2026 06:00:00 GMT"), Some(0));
        assert_eq!(after("soon"), None);
    }
}
