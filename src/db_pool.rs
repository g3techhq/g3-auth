//! A small pool of SurrealDB connections that grows under load.
//!
//! One `Surreal<C>` WebSocket connection funnels every request through one SDK
//! task and one server-side connection handler, so a single shared connection
//! caps an app at roughly 11–12k queries a second on SurrealDB 4.1, whatever
//! the database's cores. A few connections lift that; too many (more than about
//! 1–1.5 per database core, counted across every app on the database) cost
//! throughput again. See db-speed-bench's pool sweep.
//!
//! [`DbPool`] opens `min` connections up front and one more, in the background,
//! whenever every open connection already has `grow_at` requests in flight,
//! up to `max`. Connections above `min` that sit idle for `idle_after` are
//! closed. Requests never wait for a connection to open.
//!
//! A connection can die under the pool: SurrealDB 4.1 closes a WebSocket whose
//! client misses three pings, which a CPU-starved app can, and the SDK's
//! reconnect then left every query on it waiting forever (staging, 2026-12-21).
//! So the pool checks each connection every `health_every` and replaces one
//! that fails twice, leases skip a connection known to be dead, and
//! [`lease_db`] answers 503 to a request still running after
//! `request_timeout` instead of holding it (and its client) indefinitely.
//!
//! Wiring, in the app's server setup:
//!
//! ```ignore
//! let pool = DbPool::connect(DbPoolConfig::from_env()?, || async {
//!     init_db_connection().await
//! })
//! .await?;
//! let router = dioxus::server::router(App)
//!     // Every request leases the least busy connection for its lifetime and
//!     // sees it as `Extension(Arc<Surreal<C>>)`, as before.
//!     .layer(from_fn_with_state(pool.clone(), g3_auth::lease_db::<Client>))
//!     .layer(AuthSessionLayer::<AppUser, Client>::new(Some(pool.clone())))
//!     .layer(SessionLayer::new(SessionStore::new(Some(SurrealSessionPool::new(pool.clone())), cfg).await?));
//! ```
//!
//! Never clone a `Surreal<C>` itself: each clone replays a full sign-in on the
//! socket (surrealdb#7526). The pool hands out `Arc<Surreal<C>>`.

use std::{
    fmt,
    future::Future,
    ops::Deref,
    pin::Pin,
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    extract::{MatchedPath, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use surrealdb::{Connection, Surreal};

/// Sizing, normally read from the environment with [`DbPoolConfig::from_env`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbPoolConfig {
    /// Connections kept open at all times. At least 1.
    pub min: usize,
    /// The most connections this app opens. At least `min`.
    pub max: usize,
    /// Open another connection when even the least busy one has this many
    /// requests in flight. At least 1.
    pub grow_at: usize,
    /// Close a connection above `min` once it has been idle this long.
    pub idle_after: Duration,
    /// Check every connection this often and replace one that fails twice.
    /// Zero turns the check off. Only pools that can open connections check.
    pub health_every: Duration,
    /// [`lease_db`] answers 503 to a request still running after this long,
    /// and has its connection checked at once. Zero turns the limit off.
    /// [`DbPool::with_request_timeout`] sets it per route.
    pub request_timeout: Duration,
}

impl Default for DbPoolConfig {
    /// One connection, never more: the behaviour before pooling.
    fn default() -> Self {
        Self {
            min: 1,
            max: 1,
            grow_at: 2,
            idle_after: Duration::from_secs(300),
            health_every: Duration::from_secs(10),
            request_timeout: Duration::from_secs(60),
        }
    }
}

impl DbPoolConfig {
    /// Reads `SURREALDB_POOL_MIN` (default 1), `SURREALDB_POOL_MAX` (default
    /// `min`), `SURREALDB_POOL_GROW_AT` (default 2) and
    /// `SURREALDB_POOL_IDLE_SECS` (default 300), `SURREALDB_POOL_HEALTH_SECS`
    /// (default 10, 0 = off) and `SURREALDB_REQUEST_TIMEOUT_SECS` (default 60,
    /// 0 = off). An unset variable takes its default; a set one that is not a
    /// valid number is an error, named.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let num = |key: &str| -> anyhow::Result<Option<usize>> {
            match get(key) {
                None => Ok(None),
                Some(v) if v.trim().is_empty() => Ok(None),
                Some(v) => v
                    .trim()
                    .parse::<usize>()
                    .map(Some)
                    .map_err(|_| anyhow::anyhow!("{key} must be a whole number")),
            }
        };
        let min = num("SURREALDB_POOL_MIN")?.unwrap_or(1);
        let max = num("SURREALDB_POOL_MAX")?.unwrap_or(min);
        let grow_at = num("SURREALDB_POOL_GROW_AT")?.unwrap_or(2);
        let idle = num("SURREALDB_POOL_IDLE_SECS")?.unwrap_or(300);
        let health = num("SURREALDB_POOL_HEALTH_SECS")?.unwrap_or(10);
        let timeout = num("SURREALDB_REQUEST_TIMEOUT_SECS")?.unwrap_or(60);
        let config = Self {
            min,
            max,
            grow_at,
            idle_after: Duration::from_secs(idle as u64),
            health_every: Duration::from_secs(health as u64),
            request_timeout: Duration::from_secs(timeout as u64),
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.min >= 1, "SURREALDB_POOL_MIN must be at least 1");
        anyhow::ensure!(
            self.max >= self.min,
            "SURREALDB_POOL_MAX must be at least SURREALDB_POOL_MIN"
        );
        anyhow::ensure!(
            self.grow_at >= 1,
            "SURREALDB_POOL_GROW_AT must be at least 1"
        );
        Ok(())
    }
}

type Opener<C> =
    dyn Fn() -> Pin<Box<dyn Future<Output = anyhow::Result<Surreal<C>>> + Send>> + Send + Sync;

struct Slot<C: Connection> {
    db: Arc<Surreal<C>>,
    in_flight: AtomicUsize,
    /// Milliseconds since the pool started, when this slot was last released.
    last_used: AtomicU64,
    /// Health checks failed in a row.
    failures: AtomicUsize,
    /// Failed its checks: leases avoid it until it is replaced.
    dead: AtomicBool,
    /// A request on it ran past `request_timeout`: one failed check is enough.
    suspect: AtomicBool,
}

impl<C: Connection> Slot<C> {
    fn new(db: Arc<Surreal<C>>, now_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            db,
            in_flight: AtomicUsize::new(0),
            last_used: AtomicU64::new(now_ms),
            failures: AtomicUsize::new(0),
            dead: AtomicBool::new(false),
            suspect: AtomicBool::new(false),
        })
    }
}

struct Inner<C: Connection> {
    slots: RwLock<Vec<Arc<Slot<C>>>>,
    config: DbPoolConfig,
    open: Option<Arc<Opener<C>>>,
    growing: AtomicBool,
    /// Milliseconds since `started` before which no growth is tried (after a failure).
    retry_after: AtomicU64,
    next: AtomicUsize,
    started: Instant,
    /// Wakes the health check early, after a request timed out.
    check_now: tokio::sync::Notify,
}

impl<C: Connection> Inner<C> {
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

/// A pool of SurrealDB connections. Cheap to clone; clones share the pool.
pub struct DbPool<C: Connection> {
    inner: Arc<Inner<C>>,
    /// Routes with their own time limit in [`lease_db`].
    limits: Vec<(&'static [&'static str], Duration)>,
}

impl<C: Connection> Clone for DbPool<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            limits: self.limits.clone(),
        }
    }
}

impl<C: Connection> fmt::Debug for DbPool<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbPool")
            .field("size", &self.size())
            .field("config", &self.inner.config)
            .finish()
    }
}

/// A fixed pool of exactly this connection: never grows, never shrinks. For
/// tests, tools and anything that already holds one connection.
impl<C: Connection> From<Arc<Surreal<C>>> for DbPool<C> {
    fn from(db: Arc<Surreal<C>>) -> Self {
        Self::build(vec![db], DbPoolConfig::default(), None)
    }
}

impl<C: Connection> DbPool<C> {
    /// Opens `config.min` connections with `open` (each one signed in and on
    /// its namespace and database), and starts the idle sweep when the pool
    /// can grow. `open` is called again for each connection the pool adds.
    ///
    /// `open` may fail with any displayable error (`anyhow::Error`, Dioxus's
    /// `CapturedError`, ...). A failure at startup is returned with that
    /// error's message, so an opener that keeps values out of its messages
    /// keeps them out of this one too.
    pub async fn connect<F, Fut, E>(config: DbPoolConfig, open: F) -> anyhow::Result<Self>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Surreal<C>, E>> + Send + 'static,
        E: fmt::Display + Send + 'static,
    {
        config.validate()?;
        let open: Arc<Opener<C>> = Arc::new(move || {
            let opening = open();
            Box::pin(async move { opening.await.map_err(|error| anyhow::anyhow!("{error}")) })
        });
        let mut dbs = Vec::with_capacity(config.min);
        for _ in 0..config.min {
            dbs.push(Arc::new(open().await?));
        }
        let grows = config.max > config.min;
        let pool = Self::build(dbs, config, Some(open));
        if grows {
            pool.spawn_sweep();
        }
        pool.spawn_health();
        Ok(pool)
    }

    /// Like [`connect`](Self::connect), but `first`, a connection the app
    /// already opened, is the pool's first connection (never closed);
    /// `open` makes the rest. For an app that checks the database before it
    /// sizes a pool, or that hands the same connection to background work.
    pub async fn with_first<F, Fut, E>(
        first: Arc<Surreal<C>>,
        config: DbPoolConfig,
        open: F,
    ) -> anyhow::Result<Self>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Surreal<C>, E>> + Send + 'static,
        E: fmt::Display + Send + 'static,
    {
        config.validate()?;
        let open: Arc<Opener<C>> = Arc::new(move || {
            let opening = open();
            Box::pin(async move { opening.await.map_err(|error| anyhow::anyhow!("{error}")) })
        });
        let mut dbs = Vec::with_capacity(config.min);
        dbs.push(first);
        while dbs.len() < config.min {
            dbs.push(Arc::new(open().await?));
        }
        let grows = config.max > config.min;
        let pool = Self::build(dbs, config, Some(open));
        if grows {
            pool.spawn_sweep();
        }
        pool.spawn_health();
        Ok(pool)
    }

    fn build(
        dbs: Vec<Arc<Surreal<C>>>,
        config: DbPoolConfig,
        open: Option<Arc<Opener<C>>>,
    ) -> Self {
        let slots = dbs.into_iter().map(|db| Slot::new(db, 0)).collect();
        Self {
            inner: Arc::new(Inner {
                slots: RwLock::new(slots),
                config,
                open,
                growing: AtomicBool::new(false),
                retry_after: AtomicU64::new(0),
                next: AtomicUsize::new(0),
                started: Instant::now(),
                check_now: tokio::sync::Notify::new(),
            }),
            limits: Vec::new(),
        }
    }

    /// Gives `paths` their own time limit in [`lease_db`], in place of
    /// `request_timeout`; zero means none. For routes whose work is honestly
    /// long: a file import, a slow upstream. The limit cancels the handler
    /// where it stands, so an import it cuts off stays half done.
    ///
    /// A path is the route's pattern as registered
    /// (`"/api/v1/playback/{video_id}"`). Call it before handing the pool to
    /// `lease_db`: clones made earlier keep the limits they had.
    #[must_use]
    pub fn with_request_timeout(mut self, paths: &'static [&'static str], limit: Duration) -> Self {
        self.limits.push((paths, limit));
        self
    }

    fn request_timeout(&self, request: &Request) -> Duration {
        let path = request
            .extensions()
            .get::<MatchedPath>()
            .map_or_else(|| request.uri().path(), MatchedPath::as_str);
        self.limits
            .iter()
            .rev()
            .find(|(paths, _)| paths.contains(&path))
            .map_or(self.inner.config.request_timeout, |(_, limit)| *limit)
    }

    /// Connections open right now.
    pub fn size(&self) -> usize {
        self.inner
            .slots
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// The first connection, which is never closed. For long-lived holders
    /// that are not tied to a request, such as background workers.
    pub fn primary(&self) -> Arc<Surreal<C>> {
        Arc::clone(&self.inner.slots.read().unwrap_or_else(|e| e.into_inner())[0].db)
    }

    /// Leases the connection with the fewest requests in flight, until the
    /// lease is dropped. Starts opening another connection when every open
    /// one is at `grow_at` or more.
    pub fn lease(&self) -> DbLease<C> {
        let slots = self.inner.slots.read().unwrap_or_else(|e| e.into_inner());
        let n = slots.len();
        // Start the scan at a rotating index, so ties spread across connections.
        let start = self.inner.next.fetch_add(1, Ordering::Relaxed) % n;
        // A dead connection is only used when every connection is dead.
        let rank = |slot: &Slot<C>| {
            (
                slot.dead.load(Ordering::Relaxed),
                slot.in_flight.load(Ordering::Relaxed),
            )
        };
        let mut best = &slots[start];
        let mut best_rank = rank(best);
        for i in 1..n {
            let slot = &slots[(start + i) % n];
            let slot_rank = rank(slot);
            if slot_rank < best_rank {
                best = slot;
                best_rank = slot_rank;
            }
        }
        let best_load = best_rank.1;
        // Counted while the read lock is held, so the sweep (which takes the
        // write lock) never closes a connection that is being handed out.
        best.in_flight.fetch_add(1, Ordering::AcqRel);
        let slot = Arc::clone(best);
        let full = n >= self.inner.config.max;
        drop(slots);
        if !full && best_load >= self.inner.config.grow_at {
            self.grow();
        }
        DbLease {
            slot,
            pool: Arc::downgrade(&self.inner),
        }
    }
}

/// How long growth pauses after a connection fails to open.
const RETRY_AFTER: Duration = Duration::from_secs(5);

impl<C: Connection> DbPool<C> {
    /// Opens one more connection in the background, unless one is already
    /// opening, the pool is full, or growth is paused after a failure.
    fn grow(&self) {
        let Some(open) = self.inner.open.clone() else {
            return;
        };
        if self.inner.now_ms() < self.inner.retry_after.load(Ordering::Relaxed) {
            return;
        }
        if self.inner.growing.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let opened = open().await;
            let Some(inner) = weak.upgrade() else { return };
            match opened {
                Ok(db) => {
                    let mut slots = inner.slots.write().unwrap_or_else(|e| e.into_inner());
                    if slots.len() < inner.config.max {
                        let now = inner.now_ms();
                        slots.push(Slot::new(Arc::new(db), now));
                    }
                }
                Err(_) => {
                    // The error text can carry the host; the event names the failure only.
                    tracing::warn!(target: "g3::telemetry", code = "db_pool_grow_failed", "a pooled database connection failed to open");
                    inner.retry_after.store(
                        inner.now_ms() + RETRY_AFTER.as_millis() as u64,
                        Ordering::Relaxed,
                    );
                }
            }
            inner.growing.store(false, Ordering::Release);
        });
    }

    fn spawn_sweep(&self) {
        let weak = Arc::downgrade(&self.inner);
        let every = (self.inner.config.idle_after / 4)
            .clamp(Duration::from_secs(1), Duration::from_secs(60));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Some(inner) = weak.upgrade() else { return };
                sweep(&inner);
            }
        });
    }
}

/// How long one health check, or opening a replacement, may take.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);
const REPLACE_TIMEOUT: Duration = Duration::from_secs(10);
/// Failed checks in a row before a connection is replaced.
const FAILURES_TO_REPLACE: usize = 2;

impl<C: Connection> DbPool<C> {
    /// Checks every connection each `health_every` (or at once after a request
    /// timed out), and replaces the ones that keep failing.
    fn spawn_health(&self) {
        let every = self.inner.config.health_every;
        if every.is_zero() || self.inner.open.is_none() {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                {
                    let Some(inner) = weak.upgrade() else { return };
                    tokio::select! {
                        _ = tokio::time::sleep(every) => {}
                        _ = inner.check_now.notified() => {}
                    }
                }
                let Some(inner) = weak.upgrade() else { return };
                check_health(&inner).await;
            }
        });
    }
}

async fn check_health<C: Connection>(inner: &Arc<Inner<C>>) {
    let slots: Vec<Arc<Slot<C>>> = inner
        .slots
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let checks: Vec<_> = slots
        .iter()
        .map(|slot| {
            let db = Arc::clone(&slot.db);
            tokio::spawn(async move {
                matches!(
                    tokio::time::timeout(HEALTH_TIMEOUT, db.health()).await,
                    Ok(Ok(()))
                )
            })
        })
        .collect();
    for (slot, check) in slots.iter().zip(checks) {
        let healthy = check.await.unwrap_or(false);
        let suspect = slot.suspect.swap(false, Ordering::AcqRel);
        if healthy {
            slot.failures.store(0, Ordering::Relaxed);
            // It may have been given up on while the database was down, and
            // reconnected since: without this it would never be leased again.
            slot.dead.store(false, Ordering::Release);
            continue;
        }
        let failures = slot.failures.fetch_add(1, Ordering::AcqRel) + 1;
        if failures >= FAILURES_TO_REPLACE || suspect {
            if !slot.dead.swap(true, Ordering::AcqRel) {
                tracing::warn!(target: "g3::telemetry", code = "db_pool_connection_dead", "a pooled database connection stopped answering");
            }
            replace(inner, slot).await;
        }
    }
}

/// Opens a connection in `dead`'s place. Requests still holding the old one
/// keep their `Arc` until they finish (or time out in [`lease_db`]).
async fn replace<C: Connection>(inner: &Arc<Inner<C>>, dead: &Arc<Slot<C>>) {
    let Some(open) = inner.open.clone() else {
        return;
    };
    match tokio::time::timeout(REPLACE_TIMEOUT, open()).await {
        Ok(Ok(db)) => {
            let fresh = Slot::new(Arc::new(db), inner.now_ms());
            let mut slots = inner.slots.write().unwrap_or_else(|e| e.into_inner());
            if let Some(at) = slots.iter().position(|s| Arc::ptr_eq(s, dead)) {
                slots[at] = fresh;
                tracing::info!(target: "g3::telemetry", code = "db_pool_connection_replaced", "replaced a dead pooled database connection");
            }
        }
        _ => {
            // Stays dead and avoided; the next check tries again.
            tracing::warn!(target: "g3::telemetry", code = "db_pool_replace_failed", "a replacement database connection failed to open");
        }
    }
}

/// Closes idle connections above `min`, newest first. The first connection is
/// never closed. A request still holding a swept connection's `Arc` keeps it
/// open until it lets go.
fn sweep<C: Connection>(inner: &Inner<C>) {
    let idle_ms = inner.config.idle_after.as_millis() as u64;
    let now = inner.now_ms();
    let mut slots = inner.slots.write().unwrap_or_else(|e| e.into_inner());
    let mut i = slots.len();
    while i > 1 && slots.len() > inner.config.min {
        i -= 1;
        let slot = &slots[i];
        let idle = slot.in_flight.load(Ordering::Acquire) == 0
            && now.saturating_sub(slot.last_used.load(Ordering::Relaxed)) >= idle_ms;
        if idle {
            slots.remove(i);
        }
    }
}

/// One leased connection. Derefs to `Surreal<C>`; dropping it releases the lease.
pub struct DbLease<C: Connection> {
    slot: Arc<Slot<C>>,
    pool: Weak<Inner<C>>,
}

impl<C: Connection> DbLease<C> {
    /// The leased connection, to hand on as `Arc<Surreal<C>>`.
    pub fn db(&self) -> &Arc<Surreal<C>> {
        &self.slot.db
    }
}

impl<C: Connection> Deref for DbLease<C> {
    type Target = Surreal<C>;
    fn deref(&self) -> &Surreal<C> {
        &self.slot.db
    }
}

impl<C: Connection> Drop for DbLease<C> {
    fn drop(&mut self) {
        if let Some(inner) = self.pool.upgrade() {
            self.slot.last_used.store(inner.now_ms(), Ordering::Relaxed);
        }
        self.slot.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Middleware: leases a connection for the whole request and puts it on the
/// request as `Extension(Arc<Surreal<C>>)`, where [`SessionContext`](crate::SessionContext)
/// and any other extractor already look. Install it with
/// `from_fn_with_state(pool.clone(), g3_auth::lease_db::<C>)` in place of
/// `Extension(Arc::clone(&db))`.
pub async fn lease_db<C: Connection>(
    State(pool): State<DbPool<C>>,
    mut request: Request,
    next: Next,
) -> Response {
    let lease = pool.lease();
    request.extensions_mut().insert(Arc::clone(lease.db()));
    let limit = pool.request_timeout(&request);
    let response = if limit.is_zero() {
        next.run(request).await
    } else {
        match tokio::time::timeout(limit, next.run(request)).await {
            Ok(response) => response,
            Err(_) => {
                // Possibly a dead connection: have it checked now rather than
                // at the next tick.
                lease.slot.suspect.store(true, Ordering::Release);
                pool.inner.check_now.notify_one();
                tracing::warn!(target: "g3::telemetry", code = "db_request_timed_out", "a request ran past the database request timeout");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "5")],
                )
                    .into_response()
            }
        }
    };
    drop(lease);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use surrealdb::engine::local::{Db, Mem};

    async fn mem() -> anyhow::Result<Surreal<Db>> {
        let db = Surreal::new::<Mem>(()).await?;
        db.use_ns("test").use_db("test").await?;
        Ok(db)
    }

    fn config(min: usize, max: usize) -> DbPoolConfig {
        DbPoolConfig {
            min,
            max,
            grow_at: 2,
            idle_after: Duration::from_millis(50),
            health_every: Duration::ZERO,
            request_timeout: Duration::ZERO,
        }
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    #[test]
    fn config_defaults_to_one_connection() {
        let c = DbPoolConfig::from_lookup(|_| None).unwrap();
        assert_eq!(c, DbPoolConfig::default());
    }

    #[test]
    fn config_reads_the_environment() {
        let c = DbPoolConfig::from_lookup(|k| match k {
            "SURREALDB_POOL_MIN" => Some("2".into()),
            "SURREALDB_POOL_MAX" => Some(" 4 ".into()),
            "SURREALDB_POOL_GROW_AT" => Some("3".into()),
            "SURREALDB_POOL_IDLE_SECS" => Some("60".into()),
            "SURREALDB_POOL_HEALTH_SECS" => Some("0".into()),
            "SURREALDB_REQUEST_TIMEOUT_SECS" => Some("15".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            c,
            DbPoolConfig {
                min: 2,
                max: 4,
                grow_at: 3,
                idle_after: Duration::from_secs(60),
                health_every: Duration::ZERO,
                request_timeout: Duration::from_secs(15),
            }
        );
    }

    #[test]
    fn config_max_defaults_to_min() {
        let c =
            DbPoolConfig::from_lookup(|k| (k == "SURREALDB_POOL_MIN").then(|| "3".into())).unwrap();
        assert_eq!((c.min, c.max), (3, 3));
    }

    #[test]
    fn config_refuses_bad_values_by_name() {
        let err = |k: &'static str, v: &'static str| {
            DbPoolConfig::from_lookup(move |key| (key == k).then(|| v.into()))
                .unwrap_err()
                .to_string()
        };
        assert!(err("SURREALDB_POOL_MAX", "four").contains("SURREALDB_POOL_MAX"));
        assert!(err("SURREALDB_POOL_MIN", "0").contains("SURREALDB_POOL_MIN"));
        assert!(err("SURREALDB_POOL_GROW_AT", "0").contains("SURREALDB_POOL_GROW_AT"));
        let below = DbPoolConfig::from_lookup(|k| match k {
            "SURREALDB_POOL_MIN" => Some("3".into()),
            "SURREALDB_POOL_MAX" => Some("2".into()),
            _ => None,
        });
        assert!(
            below
                .unwrap_err()
                .to_string()
                .contains("at least SURREALDB_POOL_MIN")
        );
    }

    #[tokio::test]
    async fn opens_min_connections_up_front() -> anyhow::Result<()> {
        let pool = DbPool::connect(config(2, 4), mem).await?;
        assert_eq!(pool.size(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn leases_the_least_busy_connection() -> anyhow::Result<()> {
        let pool = DbPool::connect(config(2, 2), mem).await?;
        let a = pool.lease();
        let b = pool.lease();
        assert!(
            !Arc::ptr_eq(a.db(), b.db()),
            "two leases on two idle connections share one"
        );
        Ok(())
    }

    /// Takes `n` more leases one at a time, letting a background open finish
    /// between them, as requests arriving over time would.
    async fn take(pool: &DbPool<Db>, held: &mut Vec<DbLease<Db>>, n: usize) {
        for _ in 0..n {
            held.push(pool.lease());
            grown(pool).await;
        }
    }

    /// Waits until no connection is being opened, so the next lease sees the
    /// pool it grew (a fixed sleep raced with slow opens under parallel tests, and
    /// so did 2 seconds on a busy machine). The deadline only ends a hung test.
    async fn grown(pool: &DbPool<Db>) {
        tokio::task::yield_now().await;
        let deadline = Instant::now() + Duration::from_secs(30);
        while pool.inner.growing.load(Ordering::Acquire) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    #[tokio::test]
    async fn grows_only_when_every_connection_is_busy_and_stops_at_max() -> anyhow::Result<()> {
        let pool = DbPool::connect(config(1, 3), mem).await?;
        let mut held = Vec::new();
        // The first two find the only connection below grow_at (2).
        take(&pool, &mut held, 2).await;
        assert_eq!(pool.size(), 1);
        // The third finds it at 2 in flight: one more opens.
        take(&pool, &mut held, 1).await;
        assert_eq!(pool.size(), 2);
        // The new one takes the next two; the one after finds both at 2 or more.
        take(&pool, &mut held, 2).await;
        assert_eq!(pool.size(), 2);
        take(&pool, &mut held, 1).await;
        assert_eq!(pool.size(), 3);
        // Busier still: never past max.
        take(&pool, &mut held, 10).await;
        assert_eq!(pool.size(), 3);
        // Every connection answers.
        for lease in &held {
            let one: Option<i64> = lease.query("RETURN 1").await?.take(0)?;
            assert_eq!(one, Some(1));
        }
        Ok(())
    }

    #[tokio::test]
    async fn closes_idle_connections_above_min_but_not_busy_ones() -> anyhow::Result<()> {
        let pool = DbPool::connect(config(1, 3), mem).await?;
        let mut held = Vec::new();
        take(&pool, &mut held, 6).await;
        assert_eq!(pool.size(), 3);
        held.clear();
        tokio::time::sleep(Duration::from_millis(80)).await;
        sweep(&pool.inner);
        assert_eq!(pool.size(), 1);

        // A connection with a request in flight survives the sweep. The third
        // lease starts a new connection; the fourth lands on it.
        take(&pool, &mut held, 4).await;
        assert_eq!(pool.size(), 2);
        let primary = pool.primary();
        held.retain(|lease| !Arc::ptr_eq(lease.db(), &primary));
        assert!(!held.is_empty());
        tokio::time::sleep(Duration::from_millis(80)).await;
        sweep(&pool.inner);
        assert_eq!(pool.size(), 2, "a connection in use was closed");
        held.clear();
        tokio::time::sleep(Duration::from_millis(80)).await;
        sweep(&pool.inner);
        assert_eq!(pool.size(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_open_pauses_growth_and_keeps_serving() -> anyhow::Result<()> {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let pool = DbPool::connect(config(1, 3), move || {
            let n = c.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    mem().await
                } else {
                    anyhow::bail!("refused")
                }
            }
        })
        .await?;
        let held: Vec<_> = (0..6).map(|_| pool.lease()).collect();
        settle().await;
        assert_eq!(pool.size(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // Still busy, inside the pause: no new attempt.
        let mut held = held;
        take(&pool, &mut held, 3).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "growth retried before the pause ran out"
        );
        let one: Option<i64> = held[5].query("RETURN 1").await?.take(0)?;
        assert_eq!(one, Some(1));
        Ok(())
    }

    #[tokio::test]
    async fn an_opener_may_fail_with_any_displayable_error() {
        #[derive(Debug)]
        struct Refused;
        impl fmt::Display for Refused {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Could not reach SurrealDB at SURREALDB_HOST.")
            }
        }
        let error =
            DbPool::<Db>::connect(config(1, 2), || async { Err::<Surreal<Db>, _>(Refused) })
                .await
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Could not reach SurrealDB at SURREALDB_HOST."
        );
    }

    #[tokio::test]
    async fn with_first_adopts_the_connection_and_grows_from_it() -> anyhow::Result<()> {
        let first = Arc::new(mem().await?);
        let pool = DbPool::with_first(Arc::clone(&first), config(2, 3), mem).await?;
        assert_eq!(pool.size(), 2, "min counts the adopted connection");
        assert!(Arc::ptr_eq(&pool.primary(), &first));
        let mut held = Vec::new();
        take(&pool, &mut held, 5).await;
        assert_eq!(pool.size(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn a_fixed_pool_never_grows() -> anyhow::Result<()> {
        let db = Arc::new(mem().await?);
        let pool = DbPool::from(Arc::clone(&db));
        let _held: Vec<_> = (0..5).map(|_| pool.lease()).collect();
        settle().await;
        assert_eq!(pool.size(), 1);
        assert!(Arc::ptr_eq(&pool.primary(), &db));
        Ok(())
    }

    #[tokio::test]
    async fn the_middleware_holds_the_lease_for_the_request() -> anyhow::Result<()> {
        use axum::{Extension, Router, body::Body, middleware::from_fn_with_state, routing::get};
        use tower::ServiceExt;

        let pool = DbPool::connect(config(1, 1), mem).await?;
        let probe = pool.clone();
        let app = Router::new()
            .route(
                "/",
                get(move |Extension(db): Extension<Arc<Surreal<Db>>>| {
                    let probe = probe.clone();
                    async move {
                        let in_flight = probe.inner.slots.read().unwrap()[0]
                            .in_flight
                            .load(Ordering::SeqCst);
                        let one: Option<i64> = db.query("RETURN 1").await.unwrap().take(0).unwrap();
                        format!("{in_flight} {}", one.unwrap())
                    }
                }),
            )
            .layer(from_fn_with_state(pool.clone(), lease_db::<Db>));
        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty())?)
            .await?;
        let body = axum::body::to_bytes(response.into_body(), 64).await?;
        assert_eq!(&body[..], b"1 1");
        assert_eq!(
            pool.inner.slots.read().unwrap()[0]
                .in_flight
                .load(Ordering::SeqCst),
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn leases_avoid_a_dead_connection_and_replacing_it_restores_the_pool()
    -> anyhow::Result<()> {
        let pool = DbPool::connect(config(2, 2), mem).await?;
        let dead = {
            let slots = pool.inner.slots.read().unwrap();
            slots[0].dead.store(true, Ordering::Release);
            Arc::clone(&slots[0])
        };
        // Every lease goes to the live connection, however busy it gets.
        let held: Vec<_> = (0..4).map(|_| pool.lease()).collect();
        assert!(held.iter().all(|l| !Arc::ptr_eq(&l.slot, &dead)));
        drop(held);

        replace(&pool.inner, &dead).await;
        let slots = pool.inner.slots.read().unwrap();
        assert_eq!(slots.len(), 2);
        assert!(
            slots
                .iter()
                .all(|s| !Arc::ptr_eq(s, &dead) && !s.dead.load(Ordering::Acquire))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_healthy_connection_passes_its_check_and_keeps_its_place() -> anyhow::Result<()> {
        let pool = DbPool::connect(config(1, 1), mem).await?;
        let original = pool.primary();
        let slot = Arc::clone(&pool.inner.slots.read().unwrap()[0]);
        slot.failures.store(1, Ordering::Release);
        slot.suspect.store(true, Ordering::Release);
        check_health(&pool.inner).await;
        assert!(Arc::ptr_eq(&pool.primary(), &original));
        assert_eq!(slot.failures.load(Ordering::Acquire), 0);
        assert!(!slot.suspect.load(Ordering::Acquire));
        Ok(())
    }

    #[tokio::test]
    async fn a_request_past_the_time_limit_gets_503_and_flags_its_connection() -> anyhow::Result<()>
    {
        use axum::{Router, body::Body, middleware::from_fn_with_state, routing::get};
        use tower::ServiceExt;
        let mut cfg = config(1, 1);
        cfg.request_timeout = Duration::from_millis(50);
        let pool = DbPool::connect(cfg, mem).await?;
        let app = Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    "late"
                }),
            )
            .route("/fast", get(|| async { "ok" }))
            .layer(from_fn_with_state(pool.clone(), lease_db::<Db>));
        let fast = app
            .clone()
            .oneshot(Request::get("/fast").body(Body::empty())?)
            .await?;
        assert_eq!(fast.status(), StatusCode::OK);
        let slow = app
            .oneshot(Request::get("/slow").body(Body::empty())?)
            .await?;
        assert_eq!(slow.status(), StatusCode::SERVICE_UNAVAILABLE);
        let slot = Arc::clone(&pool.inner.slots.read().unwrap()[0]);
        assert!(slot.suspect.load(Ordering::Acquire));
        assert_eq!(
            slot.in_flight.load(Ordering::Acquire),
            0,
            "the lease is released"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_route_can_have_its_own_time_limit() -> anyhow::Result<()> {
        use axum::{Router, body::Body, middleware::from_fn_with_state, routing::get};
        use tower::ServiceExt;
        async fn slow() -> &'static str {
            tokio::time::sleep(Duration::from_millis(200)).await;
            "done"
        }
        let mut cfg = config(1, 1);
        cfg.request_timeout = Duration::from_millis(50);
        let pool = DbPool::connect(cfg, mem)
            .await?
            .with_request_timeout(&["/import"], Duration::ZERO)
            .with_request_timeout(&["/videos/{id}"], Duration::from_secs(5));
        let app = Router::new()
            .route("/import", get(slow))
            .route("/videos/{id}", get(slow))
            .route("/page", get(slow))
            .layer(from_fn_with_state(pool, lease_db::<Db>));
        for (path, status) in [
            ("/import", StatusCode::OK),
            ("/videos/7", StatusCode::OK),
            ("/page", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let request = Request::get(path).body(Body::empty())?;
            assert_eq!(
                app.clone().oneshot(request).await?.status(),
                status,
                "{path}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_dead_connection_that_answers_again_is_leased_again() -> anyhow::Result<()> {
        let pool = DbPool::connect(config(2, 2), mem).await?;
        // Its replacement could not open (the database was down), and then the
        // SDK reconnected by itself.
        let slot = Arc::clone(&pool.inner.slots.read().unwrap()[0]);
        slot.dead.store(true, Ordering::Release);
        slot.failures.store(FAILURES_TO_REPLACE, Ordering::Release);
        check_health(&pool.inner).await;
        let held: Vec<_> = (0..4).map(|_| pool.lease()).collect();
        assert!(held.iter().any(|lease| Arc::ptr_eq(&lease.slot, &slot)));
        Ok(())
    }
}
