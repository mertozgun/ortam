//! Throttling of failed credentials per source address (ADR 0014): after too many wrong API
//! keys or join tokens from one source, every request from it that fails the credential check
//! is answered `429` for the rest of the window. A valid credential is never refused for its
//! address. In memory only, and bounded in size.

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use ortam_proto::slots::source;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::warn;

/// Failures from one source within [`WINDOW`] before it is throttled.
pub const MAX_FAILURES: u32 = 20;
pub const WINDOW: Duration = Duration::from_secs(60);
/// Sources remembered at once. When the table is full of live windows, further sources are
/// not counted until one ends: throttling then covers fewer sources, and nobody is locked out.
const MAX_SOURCES: usize = 10_000;
/// A full table is searched for ended windows at most this often.
const PURGE_EVERY: Duration = Duration::from_secs(1);

pub struct Throttle {
    max_failures: u32,
    window: Duration,
    max_sources: usize,
    sources: Mutex<Sources>,
}

#[derive(Default)]
struct Sources {
    failures: HashMap<IpAddr, Failures>,
    /// When ended windows were last removed to make room.
    purged: Option<Instant>,
}

struct Failures {
    count: u32,
    since: Instant,
}

impl Throttle {
    pub fn new(max_failures: u32, window: Duration) -> Self {
        Self {
            max_failures,
            window,
            max_sources: MAX_SOURCES,
            sources: Mutex::default(),
        }
    }

    /// The `429` for a throttled `peer`, to send when its credential fails; `None` when the
    /// source is not throttled. Loopback peers are never throttled (`ortam_proto::slots`).
    pub fn refusal(&self, peer: IpAddr) -> Option<Response> {
        let source = source(peer)?;
        let sources = self.sources.lock().unwrap();
        let failures = sources.failures.get(&source)?;
        let left = self.window.checked_sub(failures.since.elapsed())?;
        (failures.count >= self.max_failures).then(|| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, (left.as_secs() + 1).to_string())],
                crate::state::api_err(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many failed attempts from this address; try again later",
                )
                .1,
            )
                .into_response()
        })
    }

    /// Counts a failed credential from `peer`. `what` names the credential in the log line
    /// written when the source becomes throttled.
    pub fn failed(&self, peer: IpAddr, what: &'static str) {
        let Some(source) = source(peer) else {
            return;
        };
        let mut sources = self.sources.lock().unwrap();
        if !sources.failures.contains_key(&source) && sources.failures.len() >= self.max_sources {
            // Looking through a full table is not free, and a flood of new sources asks for
            // it on every request.
            if sources.purged.is_none_or(|at| at.elapsed() >= PURGE_EVERY) {
                sources.purged = Some(Instant::now());
                sources.failures.retain(|_, f| f.since.elapsed() < self.window);
            }
            if sources.failures.len() >= self.max_sources {
                return;
            }
        }
        let failures = sources.failures.entry(source).or_insert(Failures {
            count: 0,
            since: Instant::now(),
        });
        if failures.since.elapsed() >= self.window {
            *failures = Failures {
                count: 0,
                since: Instant::now(),
            };
        }
        failures.count += 1;
        if failures.count == self.max_failures {
            warn!(
                event = "auth_throttled",
                %source,
                credential = what,
                failures = failures.count,
                window_secs = self.window.as_secs(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_source_is_throttled_at_the_limit_until_its_window_ends() {
        let throttle = Throttle::new(3, Duration::from_millis(200));
        let (a, b) = (ip("203.0.113.1"), ip("203.0.113.2"));
        for _ in 0..2 {
            throttle.failed(a, "api_key");
            assert!(throttle.refusal(a).is_none());
        }
        throttle.failed(a, "api_key");
        let refusal = throttle.refusal(a).expect("throttled at the limit");
        assert_eq!(refusal.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refusal.headers()[header::RETRY_AFTER], "1");
        assert!(throttle.refusal(b).is_none(), "another source is not affected");

        std::thread::sleep(Duration::from_millis(220));
        assert!(throttle.refusal(a).is_none(), "the window ended");
        throttle.failed(a, "api_key");
        assert!(throttle.refusal(a).is_none(), "a new window starts counting at one");
    }

    #[test]
    fn loopback_is_never_throttled_and_an_ipv6_64_is_one_source() {
        let throttle = Throttle::new(1, Duration::from_secs(60));
        for loopback in ["127.0.0.1", "::1"] {
            throttle.failed(ip(loopback), "api_key");
            assert!(throttle.refusal(ip(loopback)).is_none());
        }
        assert!(throttle.sources.lock().unwrap().failures.is_empty());
        throttle.failed(ip("2001:db8::1"), "join_token");
        assert!(throttle.refusal(ip("2001:db8::ffff:2")).is_some());
        assert!(throttle.refusal(ip("2001:db8:0:1::1")).is_none());
    }

    #[test]
    fn the_table_is_bounded_and_ended_windows_make_room() {
        let mut throttle = Throttle::new(1, Duration::from_millis(100));
        throttle.max_sources = 2;
        let (a, b, c) = (ip("203.0.113.1"), ip("203.0.113.2"), ip("203.0.113.3"));
        throttle.failed(a, "api_key");
        throttle.failed(b, "api_key");
        // Full: a third source is not counted, the two known ones stay throttled.
        throttle.failed(c, "api_key");
        assert!(throttle.refusal(c).is_none());
        assert!(throttle.refusal(a).is_some() && throttle.refusal(b).is_some());
        assert_eq!(throttle.sources.lock().unwrap().failures.len(), 2);

        // Once the windows ended the table has room again; it is searched for that at most
        // once a second.
        std::thread::sleep(Duration::from_millis(120));
        throttle.failed(c, "api_key");
        assert!(throttle.refusal(c).is_none(), "searched a moment ago");
        throttle.sources.lock().unwrap().purged = Instant::now().checked_sub(PURGE_EVERY);
        throttle.failed(c, "api_key");
        assert!(throttle.refusal(c).is_some());
        assert_eq!(throttle.sources.lock().unwrap().failures.len(), 1);
    }
}
