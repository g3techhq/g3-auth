//! Rate limits for the endpoints where volume is itself the abuse: signing in,
//! creating accounts, redeeming codes.
//!
//! ```ignore
//! let limits = RateLimits::new()
//!     // Names the address header per deployment (see below); unset, limits key on the session.
//!     .client_ip_header_from_env("CLIENT_IP_HEADER")
//!     .limit(Limit::per_hour(&["/api/v1/sign_up_email", "/api/v1/sign_in_guest"], KeyBy::ClientIp, 10))
//!     .limit(Limit::per_hour(&["/api/v1/sign_in_email"], KeyBy::ClientIp, 30));
//!
//! let router = limits.apply(router);
//! ```
//!
//! # What a limit keys on
//!
//! - [`KeyBy::Global`] is one shared bucket, so rotating cookies or addresses
//!   cannot reset it. Pair it with client limits: a request that its own
//!   client's limit refuses does not count here, so one client cannot use up
//!   what everybody shares.
//! - [`KeyBy::Session`] is the `session` cookie `axum_session` sets. A new
//!   session is a fresh bucket, so this limits a browser, not an attacker, who
//!   makes one up. Requests without the cookie share one bucket; for what a
//!   signed-out visitor may call, use [`KeyBy::ClientIp`].
//! - [`KeyBy::ClientIp`] is a header naming the visitor's address. It is only as
//!   trustworthy as whatever sets it: a header like `cf-connecting-ip` is safe
//!   only when nobody but the proxy that sets it can reach the app, since
//!   otherwise a client sends its own. With no header configured, or none on the
//!   request (local development), it falls back to the session. **A server that
//!   strangers can reach must name one.** Without it, everybody who is signed out
//!   in an installed app shares one bucket, because only page loads and sign-ins
//!   give the cookie (see `SessionLayer`): thirty wrong
//!   passwords an hour, from anyone, keep them all out. And whoever makes a
//!   cookie up has a bucket of their own. A release build says so when it starts.
//!
//!   An IPv6 address counts as its network. One connection or rented server has
//!   2^64 addresses (a /64), so that is the key; and because a whole /48 costs
//!   nothing either, everything in one shares ten times the quota.
//!
//! # Which requests a limit covers
//!
//! Those whose path is in its list, or whose route is: `/apps/{app}/buy` counts
//! every app's page together.
//!
//! The IP is not read from the connection because Dioxus's server loop does not
//! attach `ConnectInfo`, so `tower_governor`'s peer-address extractors never find
//! a key.
//!
//! A limit is answered with a `429` shaped like Dioxus's own error payload
//! (`{"message", "code"}`) and a `Retry-After`, so the client reads it as a server
//! function error and shows the message as written.

use std::{net::IpAddr, num::NonZeroU32, sync::Arc};

use axum::{
    body::Body,
    extract::{MatchedPath, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter, clock::Clock};

/// The cookie `axum_session` keeps the visitor's session in.
const SESSION_COOKIE: &str = "session";

/// Keys are kept per visitor; past this many, stale ones are dropped so a flood
/// of one-off keys cannot grow memory without bound.
const MAX_TRACKED_KEYS: usize = 50_000;

/// How many /64 networks' worth of requests one IPv6 /48 may send.
const NETWORKS: u32 = 10;

/// What a [`Limit`] counts requests by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyBy {
    /// One shared bucket, including requests with forged or missing cookies.
    /// Use alongside per-client limits to bound total expensive work.
    Global,
    /// The visitor's session cookie.
    Session,
    /// The visitor's address, from [`RateLimits::client_ip_header`].
    ClientIp,
}

/// One limit: some paths, a key, and a quota.
pub struct Limit {
    paths: &'static [&'static str],
    key_by: KeyBy,
    limiter: DefaultKeyedRateLimiter<String>,
    /// The same for a whole IPv6 /48; only a [`KeyBy::ClientIp`] limit uses it.
    networks: DefaultKeyedRateLimiter<String>,
}

impl Limit {
    /// At most `count` requests an hour to `paths` for each key, in a burst or
    /// spread out.
    ///
    /// # Panics
    ///
    /// If `count` is zero.
    pub fn per_hour(paths: &'static [&'static str], key_by: KeyBy, count: u32) -> Self {
        Self::new(paths, key_by, Quota::per_hour, count)
    }

    /// At most `count` requests a minute to `paths` for each key.
    ///
    /// # Panics
    ///
    /// If `count` is zero.
    pub fn per_minute(paths: &'static [&'static str], key_by: KeyBy, count: u32) -> Self {
        Self::new(paths, key_by, Quota::per_minute, count)
    }

    fn new(
        paths: &'static [&'static str],
        key_by: KeyBy,
        quota: fn(NonZeroU32) -> Quota,
        count: u32,
    ) -> Self {
        Self {
            paths,
            key_by,
            limiter: RateLimiter::keyed(quota(non_zero(count))),
            networks: RateLimiter::keyed(quota(non_zero(count.saturating_mul(NETWORKS)))),
        }
    }
}

/// Counts one request against `key`: `None` when it may proceed, else the
/// seconds until it may.
fn count(limiter: &DefaultKeyedRateLimiter<String>, key: &String) -> Option<u64> {
    let verdict = limiter.check_key(key);
    if limiter.len() > MAX_TRACKED_KEYS {
        limiter.retain_recent();
    }
    let not_until = verdict.err()?;
    Some(
        not_until
            .wait_time_from(limiter.clock().now())
            .as_secs()
            .max(1),
    )
}

/// An address as a key, and for IPv6 the wider network it is in.
fn address_keys(address: &str) -> (String, Option<String>) {
    let address = address.trim();
    match address.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(ip)) => {
            let [a, b, c, d, ..] = ip.segments();
            (
                format!("ip:{a:x}:{b:x}:{c:x}:{d:x}::/64"),
                Some(format!("ip:{a:x}:{b:x}:{c:x}::/48")),
            )
        }
        Ok(ip) => (format!("ip:{ip}"), None),
        Err(_) => (format!("ip:{address}"), None),
    }
}

fn non_zero(count: u32) -> NonZeroU32 {
    NonZeroU32::new(count).expect("a rate limit must allow at least one request")
}

/// A set of [`Limit`]s, applied as one layer.
#[derive(Default)]
pub struct RateLimits {
    limits: Vec<Limit>,
    client_ip_header: Option<String>,
}

impl RateLimits {
    /// No limits yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The request header that carries the visitor's address, such as
    /// `cf-connecting-ip`. Only name one that nobody but your proxy can set.
    #[must_use]
    pub fn client_ip_header(mut self, name: impl Into<String>) -> Self {
        self.client_ip_header = Some(name.into());
        self
    }

    /// The same, read from the environment variable `var` (empty or unset means
    /// none). Whether a header can be trusted is a fact about the deployment, not
    /// the code, so a deployment names it: `CLIENT_IP_HEADER=cf-connecting-ip` when
    /// only Cloudflare can reach the app.
    #[must_use]
    pub fn client_ip_header_from_env(self, var: &str) -> Self {
        match std::env::var(var)
            .ok()
            .map(|value| value.trim().to_string())
        {
            Some(name) if !name.is_empty() => self.client_ip_header(name),
            _ => self,
        }
    }

    /// Adds a limit. A path in two limits is counted against both.
    #[must_use]
    pub fn limit(mut self, limit: Limit) -> Self {
        self.limits.push(limit);
        self
    }

    /// These limits, shared, as the state [`enforce`] takes.
    pub fn shared(self) -> Arc<RateLimits> {
        if self.needs_a_header() && !cfg!(debug_assertions) {
            eprintln!(
                "g3-auth: no header with the visitor's address is named (CLIENT_IP_HEADER), so \
                 everybody who is signed out shares one rate limit. Name the one your proxy writes."
            );
        }
        Arc::new(self)
    }

    /// Whether a limit counts by address and nothing says where the address is.
    fn needs_a_header(&self) -> bool {
        let by_address = |limit: &Limit| limit.key_by == KeyBy::ClientIp;
        self.client_ip_header.is_none() && self.limits.iter().any(by_address)
    }

    /// Wraps `router` so these limits apply to its requests. Layers wrap only the
    /// routes registered before them, so call this where the session layer's
    /// `Cookie` is already visible and the routes it should cover exist.
    pub fn apply<S>(self, router: axum::Router<S>) -> axum::Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        router.layer(axum::middleware::from_fn_with_state(self.shared(), enforce))
    }

    /// The key, and for an IPv6 address the key of its wider network.
    fn key(&self, by: KeyBy, headers: &HeaderMap) -> (String, Option<String>) {
        let session = || (format!("session:{}", session_key(headers)), None);
        match by {
            KeyBy::Global => ("global".to_string(), None),
            KeyBy::Session => session(),
            KeyBy::ClientIp => self
                .client_ip_header
                .as_deref()
                .and_then(|name| headers.get(name))
                .and_then(|value| value.to_str().ok())
                .map_or_else(session, address_keys),
        }
    }

    /// `None` when a request for `path`, answered by `route`, may proceed, else
    /// how long until it may.
    fn check(&self, path: &str, route: Option<&str>, headers: &HeaderMap) -> Option<u64> {
        let covers = |covered: &&str| *covered == path || Some(*covered) == route;
        let applies = |limit: &&Limit| limit.paths.iter().any(covers);
        let (shared, own): (Vec<_>, Vec<_>) = self
            .limits
            .iter()
            .filter(applies)
            .partition(|limit| limit.key_by == KeyBy::Global);
        // The client's own limits first. A request they refuse must not use up
        // what everybody shares: one address could keep everyone out that way.
        [own, shared].into_iter().find_map(|limits| {
            limits
                .into_iter()
                .filter_map(|limit| {
                    let (key, network) = self.key(limit.key_by, headers);
                    count(&limit.limiter, &key).or_else(|| count(&limit.networks, &network?))
                })
                .max()
        })
    }
}

/// Everybody without the cookie shares one bucket.
fn session_key(headers: &HeaderMap) -> String {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| {
            raw.split(';').find_map(|pair| {
                let (name, value) = pair.trim().split_once('=')?;
                (name == SESSION_COOKIE).then(|| value.to_string())
            })
        })
        .unwrap_or_else(|| "no-session".to_string())
}

/// The middleware behind [`RateLimits::apply`], for a router built as one
/// expression: `.layer(from_fn_with_state(limits.shared(), rate_limit::enforce))`.
pub async fn enforce(
    State(limits): State<Arc<RateLimits>>,
    request: Request,
    next: Next,
) -> Response {
    let route = request.extensions().get::<MatchedPath>();
    let route = route.map(MatchedPath::as_str);
    match limits.check(request.uri().path(), route, request.headers()) {
        None => next.run(request).await,
        Some(retry_after) => too_many_requests(retry_after),
    }
}

fn too_many_requests(retry_after_secs: u64) -> Response {
    let body = serde_json::json!({
        "message": "You're doing that too often. Please wait a moment and try again.",
        "code": 429,
    });
    (
        StatusCode::TOO_MANY_REQUESTS,
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::RETRY_AFTER, retry_after_secs.to_string()),
        ],
        Body::from(body.to_string()),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::{Router, http::HeaderValue, routing::post};
    use tower::ServiceExt;

    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    const SIGN_IN: &[&str] = &["/sign_in"];

    #[test]
    fn forged_cookies_cannot_reset_a_global_limit() {
        let limits = RateLimits::new().limit(Limit::per_hour(SIGN_IN, KeyBy::Global, 2));
        assert!(
            limits
                .check("/sign_in", None, &headers(&[("cookie", "session=one")]))
                .is_none()
        );
        assert!(
            limits
                .check("/sign_in", None, &headers(&[("cookie", "session=two")]))
                .is_none()
        );
        assert!(
            limits
                .check("/sign_in", None, &headers(&[("cookie", "session=three")]))
                .is_some()
        );
        assert!(limits.check("/other", None, &HeaderMap::new()).is_none());
    }

    #[test]
    fn a_session_is_keyed_by_its_cookie_and_a_missing_one_shares_a_bucket() {
        let limits = RateLimits::new();
        assert_eq!(
            limits
                .key(KeyBy::Session, &headers(&[("cookie", "a=1; session=abc")]))
                .0,
            "session:abc"
        );
        assert_eq!(
            limits.key(KeyBy::Session, &HeaderMap::new()).0,
            "session:no-session"
        );
    }

    #[test]
    fn the_address_is_used_only_when_a_header_is_named_and_present() {
        let named = RateLimits::new().client_ip_header("cf-connecting-ip");
        let both = headers(&[
            ("cf-connecting-ip", " 203.0.113.7 "),
            ("cookie", "session=abc"),
        ]);
        assert_eq!(named.key(KeyBy::ClientIp, &both).0, "ip:203.0.113.7");
        // No header on the request, or none configured: the session, never one shared bucket.
        assert_eq!(
            named
                .key(KeyBy::ClientIp, &headers(&[("cookie", "session=abc")]))
                .0,
            "session:abc"
        );
        assert_eq!(
            RateLimits::new().key(KeyBy::ClientIp, &both).0,
            "session:abc"
        );
    }

    #[test]
    fn an_ipv6_address_counts_as_its_network() {
        let key = |address| address_keys(address).0;
        assert_eq!(key("2001:db8:1:2::1"), key("2001:DB8:1:2:ffff:1:2:3"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        // An IPv4 address written as IPv6 is that IPv4 address.
        assert_eq!(key("::ffff:203.0.113.7"), key("203.0.113.7"));
        assert_ne!(key("::ffff:203.0.113.7"), key("::ffff:203.0.113.8"));
        assert_eq!(address_keys("unix:socket"), ("ip:unix:socket".into(), None));

        let limits = RateLimits::new()
            .client_ip_header("x-client-ip")
            .limit(Limit::per_hour(SIGN_IN, KeyBy::ClientIp, 2));
        let allowed = |addresses: Vec<String>| {
            addresses
                .iter()
                .filter(|address| {
                    limits
                        .check("/sign_in", None, &headers(&[("x-client-ip", address)]))
                        .is_none()
                })
                .count()
        };
        let same_64 = (0..100).map(|n| format!("2001:db8:1:1::{n:x}")).collect();
        assert_eq!(
            allowed(same_64),
            2,
            "one connection, however many addresses"
        );
        // The refused 98 did not use up the /48's share.
        let same_48 = (2..100).map(|n| format!("2001:db8:1:{n:x}::1")).collect();
        assert_eq!(allowed(same_48), 18, "a /48 gets ten connections' worth");
        assert_eq!(allowed(vec!["2001:db8:2::1".into()]), 1, "another network");
    }

    #[test]
    fn one_address_cannot_use_up_what_everybody_shares() {
        let limits = RateLimits::new()
            .client_ip_header("x-client-ip")
            // Shared first, as the apps list them: the order must not matter.
            .limit(Limit::per_hour(SIGN_IN, KeyBy::Global, 10))
            .limit(Limit::per_hour(SIGN_IN, KeyBy::ClientIp, 4));
        let try_from = |address: &str| {
            limits
                .check("/sign_in", None, &headers(&[("x-client-ip", address)]))
                .is_none()
        };
        let stranger = (0..500).filter(|_| try_from("198.51.100.1")).count();
        assert_eq!(stranger, 4);
        assert!(try_from("203.0.113.7"), "the owner gets in all the same");
        // Many addresses together are still held to the shared limit.
        let crowd = (0..100)
            .filter(|n| try_from(&format!("192.0.2.{n}")))
            .count();
        assert_eq!(crowd, 5);
    }

    #[test]
    fn a_limit_lets_a_burst_through_then_refuses_with_a_wait() {
        let limits = RateLimits::new().limit(Limit::per_hour(SIGN_IN, KeyBy::Session, 3));
        let visitor = headers(&[("cookie", "session=abc")]);
        for _ in 0..3 {
            assert_eq!(limits.check("/sign_in", None, &visitor), None);
        }
        let wait = limits
            .check("/sign_in", None, &visitor)
            .expect("the fourth is refused");
        assert!((1..=3600).contains(&wait), "{wait}");
        // Another visitor, and another path, are unaffected.
        assert_eq!(
            limits.check("/sign_in", None, &headers(&[("cookie", "session=other")])),
            None
        );
        assert_eq!(limits.check("/elsewhere", None, &visitor), None);
    }

    #[test]
    fn changing_session_does_not_reset_an_address_limit() {
        let limits = RateLimits::new()
            .client_ip_header("x-client-ip")
            .limit(Limit::per_hour(SIGN_IN, KeyBy::ClientIp, 2));
        let from = |session: &str| headers(&[("x-client-ip", "198.51.100.1"), ("cookie", session)]);
        assert_eq!(limits.check("/sign_in", None, &from("session=one")), None);
        assert_eq!(limits.check("/sign_in", None, &from("session=two")), None);
        assert!(
            limits
                .check("/sign_in", None, &from("session=three"))
                .is_some()
        );
    }

    #[tokio::test]
    async fn the_layer_answers_429_in_the_shape_the_client_reads() {
        let app = RateLimits::new()
            .limit(Limit::per_hour(SIGN_IN, KeyBy::Session, 1))
            .apply(Router::new().route("/sign_in", post(|| async { "ok" })));

        let call = || {
            Request::builder()
                .method("POST")
                .uri("/sign_in")
                .header("cookie", "session=abc")
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            app.clone().oneshot(call()).await.unwrap().status(),
            StatusCode::OK
        );

        let refused = app.oneshot(call()).await.unwrap();
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(refused.headers().contains_key(header::RETRY_AFTER));
        let bytes = axum::body::to_bytes(refused.into_body(), 4096)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["code"], 429);
        assert!(payload["message"].as_str().unwrap().contains("too often"));
    }

    /// `/apps/{app}/buy` is one page to a limit, whichever app it sells.
    #[tokio::test]
    async fn a_limit_on_a_route_counts_all_its_paths_together() {
        const PATHS: &[&str] = &["/v1/apps/{app}/buy"];
        let apps = Router::new()
            .route("/apps/{app}/buy", post(|| async { "ok" }))
            .route("/apps/{app}/terms", post(|| async { "ok" }));
        let app = RateLimits::new()
            .client_ip_header("cf-connecting-ip")
            .limit(Limit::per_hour(PATHS, KeyBy::ClientIp, 2))
            .apply(Router::new().nest("/v1", apps));
        let ask = async |path: &str| {
            let request = Request::post(path)
                .header("cf-connecting-ip", "203.0.113.7")
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request).await.unwrap().status()
        };
        assert_eq!(ask("/v1/apps/tally/buy").await, StatusCode::OK);
        assert_eq!(ask("/v1/apps/skicut/buy").await, StatusCode::OK);
        let third = ask("/v1/apps/other/buy").await;
        assert_eq!(third, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(ask("/v1/apps/tally/terms").await, StatusCode::OK);
    }

    #[test]
    fn a_server_that_counts_by_address_needs_to_know_where_it_is() {
        let by_address = || RateLimits::new().limit(Limit::per_hour(SIGN_IN, KeyBy::ClientIp, 2));
        assert!(by_address().needs_a_header());
        assert!(!by_address().client_ip_header("x-real-ip").needs_a_header());
        let everybody = Limit::per_hour(SIGN_IN, KeyBy::Global, 2);
        assert!(!RateLimits::new().limit(everybody).needs_a_header());
    }
}
