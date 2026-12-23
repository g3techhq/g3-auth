//! axum_session's layer, with sign-ins kept whole while other requests of the
//! same browser are in flight.
//!
//! A sign-in moves the session to a new id. axum_session does that after the
//! handler, from a flag on data that every request of the session shares, so on
//! its own any of them could make the move: the sign-in was then answered with
//! the old id, and the other request was handed the signed-in session. A
//! request that merely ended later gave the browser its old id back.
//!
//! Requests that arrive together while their session is not in memory, as after
//! a restart, each read it from the database, and each puts its own copy in
//! memory. The last one replaced what another had already changed: a sign-in
//! was forgotten, and a sign-out was undone.
//!
//! This holds within one server process. Another server on the same database
//! keeps its own copy of a session it has served, for as long as axum_session
//! keeps sessions in memory (an hour by default).

use std::{
    collections::HashMap,
    convert::Infallible,
    fmt,
    hash::{BuildHasher, RandomState},
    marker::PhantomData,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    http::{
        HeaderMap, HeaderValue, Request, Response, StatusCode,
        header::{COOKIE, RETRY_AFTER, SET_COOKIE},
    },
};
use axum_session::{DatabasePool, Session, SessionStore};
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};
use tower_layer::Layer;
use tower_service::Service;

/// The longest a request waits for another one of the same session, which only
/// happens while the database is busy with that session. Then it answers 503,
/// without a session cookie. It never goes on with a session that another
/// request may have ended; a sign-in or sign-out that ran out of time leaves
/// the session signed out.
const LONGEST_WAIT: Duration = Duration::from_secs(10);

/// How long an id that a sign-in replaced is remembered. A request that started
/// before the browser had the new one can end this much later.
const REMEMBERED: Duration = Duration::from_secs(120);

/// The turns are spread over this many maps, so requests rarely meet.
const SHARDS: usize = 16;

/// Reads through a poisoned lock: every update here is a single step.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The session layer to use in place of `axum_session::SessionLayer`.
///
/// It keeps a sign-in or sign-out made through
/// [`SessionContext::auth_session`](crate::SessionContext::auth_session) to the
/// request that made it, whatever else the browser has in flight: only that
/// answer carries the new session, and no other brings the old one back.
///
/// Session cookies must be unsigned, axum_session's default.
pub struct SessionLayer<T>
where
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    layer: axum_session::SessionLayer<T>,
    store: Arc<SessionStore<T>>,
    turns: Arc<Turns>,
    cookie: Arc<str>,
}

impl<T> SessionLayer<T>
where
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    /// The layer over `store`.
    #[must_use]
    pub fn new(store: SessionStore<T>) -> Self {
        Self {
            layer: axum_session::SessionLayer::new(store.clone()),
            store: Arc::new(store),
            turns: Arc::new(Turns::default()),
            cookie: "session".into(),
        }
    }

    /// For an app that renamed the cookie (`SessionConfig::with_session_name`).
    #[must_use]
    pub fn with_cookie_name(mut self, name: &str) -> Self {
        self.cookie = name.into();
        self
    }
}

impl<T> Clone for SessionLayer<T>
where
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            store: Arc::clone(&self.store),
            turns: Arc::clone(&self.turns),
            cookie: Arc::clone(&self.cookie),
        }
    }
}

impl<S, T> Layer<S> for SessionLayer<T>
where
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    type Service = Arriving<<axum_session::SessionLayer<T> as Layer<Ending<S, T>>>::Service, T>;

    fn layer(&self, inner: S) -> Self::Service {
        Arriving {
            inner: self.layer.layer(Ending {
                inner,
                turns: Arc::clone(&self.turns),
                pool: PhantomData,
            }),
            store: Arc::clone(&self.store),
            turns: Arc::clone(&self.turns),
            cookie: Arc::clone(&self.cookie),
        }
    }
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Called with whether the session can move; if not, it is signed out.
type Move = Box<dyn FnOnce(bool) + Send>;

/// The move of a session to a new id that a request's handler asked for, by
/// signing someone in or out. Kept until the handler is done; `None` after.
#[derive(Clone)]
pub(crate) struct Moves(Arc<Mutex<Option<Option<Move>>>>);

impl Moves {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Some(None))))
    }

    /// Leaves `make` for when the handler is done, or makes the move now if
    /// it already is, as for a task the handler left running.
    pub(crate) fn ask(&self, make: impl FnOnce(bool) + Send + 'static) {
        let mut asked = lock(&self.0);
        match asked.as_mut() {
            Some(asked) => *asked = Some(Box::new(make)),
            None => {
                drop(asked);
                make(true);
            }
        }
    }

    /// Ends the asking and returns the move, if there is one to make.
    fn finish(&self) -> Option<Move> {
        lock(&self.0).take().flatten()
    }
}

/// What a request holds on the way through axum_session. Only this module sees
/// it, so nothing a handler keeps can hold a turn.
#[derive(Clone, Default)]
struct Slot(Arc<Mutex<Held>>);

#[derive(Default)]
struct Held {
    /// The right to read the session, until it is in memory.
    reading: Option<Turn>,
    /// The right to finish the answer, until its cookies are set.
    ending: Option<Turn>,
    /// The wait for that right ran out.
    too_late: bool,
}

/// Outside axum_session: sees the request before its session is read, and the
/// answer with its cookies.
pub struct Arriving<S, T>
where
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    inner: S,
    store: Arc<SessionStore<T>>,
    turns: Arc<Turns>,
    cookie: Arc<str>,
}

impl<S: Clone, T> Clone for Arriving<S, T>
where
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            store: Arc::clone(&self.store),
            turns: Arc::clone(&self.turns),
            cookie: Arc::clone(&self.cookie),
        }
    }
}

impl<S, T, B, R> Service<Request<B>> for Arriving<S, T>
where
    S: Service<Request<B>, Response = Response<R>, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
    R: Default + Send + 'static,
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    type Response = Response<R>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        let slot = Slot::default();
        request.extensions_mut().insert(slot.clone());
        let turns = Arc::clone(&self.turns);
        let cookie = Arc::clone(&self.cookie);

        // In memory, as nearly always, there is nothing to wait for.
        let in_memory = |id: &str, store: &SessionStore<T>| store.verify(id.to_owned()).is_ok();
        let unread = session_id(request.headers(), &cookie)
            .filter(|id| !in_memory(id, &self.store))
            .map(str::to_owned);
        let Some(id) = unread else {
            let answer = self.inner.call(request);
            return Box::pin(async move { Ok(settled(answer.await?, &slot, &turns, &cookie)) });
        };

        let store = Arc::clone(&self.store);
        let next = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, next);
        Box::pin(async move {
            let turn = turns.take(id.clone(), true).await;
            if !in_memory(&id, &store) {
                if turn.guard.is_none() {
                    // Reading it beside the request that hangs could undo
                    // what that one is about to change.
                    return Ok(try_again());
                }
                lock(&slot.0).reading = Some(turn);
            }
            Ok(settled(inner.call(request).await?, &slot, &turns, &cookie))
        })
    }
}

/// The answer of a request that waited too long for its session.
fn try_again<R: Default>() -> Response<R> {
    let mut response = Response::new(R::default());
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let soon = HeaderValue::from_static("5");
    response.headers_mut().insert(RETRY_AFTER, soon);
    response
}

/// `response` with the cookies it may set, and its turn given back.
fn settled<R: Default>(
    mut response: Response<R>,
    slot: &Slot,
    turns: &Turns,
    cookie: &str,
) -> Response<R> {
    let (ending, too_late) = {
        let mut held = lock(&slot.0);
        (held.ending.take(), held.too_late)
    };
    if too_late {
        return try_again();
    }
    if let Some(turn) = ending {
        turns.settle(&turn.id, cookie, response.headers_mut());
    }
    response
}

/// The session id a browser sent. axum_session takes the last one as well.
fn session_id<'a>(headers: &'a HeaderMap, cookie: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .rfind(|(name, value)| *name == cookie && !value.is_empty())
        .map(|(_, value)| value)
}

/// Inside axum_session: runs between the handler and axum_session's own work
/// on the answer, which is what a turn covers.
pub struct Ending<S, T> {
    inner: S,
    turns: Arc<Turns>,
    pool: PhantomData<fn() -> T>,
}

impl<S: Clone, T> Clone for Ending<S, T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            turns: Arc::clone(&self.turns),
            pool: PhantomData,
        }
    }
}

impl<S, T, B, R> Service<Request<B>> for Ending<S, T>
where
    S: Service<Request<B>, Response = Response<R>, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
    R: axum::body::HttpBody<Data = Bytes> + Send + 'static,
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    type Response = Response<R>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        let slot = request.extensions_mut().remove::<Slot>();
        // The session is in memory now, so the others can go on.
        let read = slot.as_ref().and_then(|slot| lock(&slot.0).reading.take());
        drop(read);
        let id = request
            .extensions()
            .get::<Session<T>>()
            .map(Session::get_session_id);
        let moves = Moves::new();
        request.extensions_mut().insert(moves.clone());
        let turns = Arc::clone(&self.turns);
        let answer = self.inner.call(request);
        Box::pin(async move {
            let response = answer.await?;
            if let (Some(slot), Some(id)) = (slot, id) {
                let make = moves.finish();
                let turn = turns.take(id, make.is_some()).await;
                let alone = turn.guard.is_some();
                if let Some(make) = make {
                    // From here axum_session makes the move for this request,
                    // and no other one of this session is looking.
                    make(alone);
                }
                let mut held = lock(&slot.0);
                held.too_late = !alone;
                held.ending = Some(turn);
            }
            Ok(response)
        })
    }
}

/// Who is reading a session or finishing an answer for it, and which ids were
/// replaced.
struct Turns {
    shards: [Mutex<Shard>; SHARDS],
    hasher: RandomState,
}

#[derive(Default)]
struct Shard {
    /// One lock per session being read or answered for, and no others.
    turns: HashMap<String, Arc<RwLock<()>>>,
    /// Ids a sign-in or sign-out replaced, and when.
    replaced: HashMap<String, Instant>,
    /// How many of those to reach before looking for ones to forget.
    sweep_at: usize,
}

/// A request's right to work on a session: alone when it reads it from the
/// database or moves it to a new id, together with the others when it finishes
/// an ordinary answer.
struct Turn {
    turns: Arc<Turns>,
    id: String,
    lock: Option<Arc<RwLock<()>>>,
    guard: Option<Guard>,
}

#[expect(dead_code, reason = "held for what dropping them does")]
enum Guard {
    Shared(OwnedRwLockReadGuard<()>),
    Alone(OwnedRwLockWriteGuard<()>),
}

impl Default for Turns {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::default()),
            hasher: RandomState::new(),
        }
    }
}

impl fmt::Debug for Turns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Turns").finish_non_exhaustive()
    }
}

impl Turns {
    fn shard(&self, id: &str) -> MutexGuard<'_, Shard> {
        lock(&self.shards[self.hasher.hash_one(id) as usize % SHARDS])
    }

    /// Waits for this request's turn on session `id`, [`LONGEST_WAIT`] at most.
    /// Ordinary requests wait only while a sign-in is moving the session.
    async fn take(self: &Arc<Self>, id: String, alone: bool) -> Turn {
        let lock = {
            let mut shard = self.shard(&id);
            match shard.turns.get(&id) {
                Some(lock) => Arc::clone(lock),
                None => Arc::clone(shard.turns.entry(id.clone()).or_default()),
            }
        };
        // Made before waiting, so a client that hangs up leaves nothing behind.
        let mut turn = Turn {
            turns: Arc::clone(self),
            id,
            lock: Some(Arc::clone(&lock)),
            guard: None,
        };
        turn.guard = if alone {
            match Arc::clone(&lock).try_write_owned() {
                Ok(guard) => Some(Guard::Alone(guard)),
                Err(_) => tokio::time::timeout(LONGEST_WAIT, lock.write_owned())
                    .await
                    .ok()
                    .map(Guard::Alone),
            }
        } else {
            match Arc::clone(&lock).try_read_owned() {
                Ok(guard) => Some(Guard::Shared(guard)),
                Err(_) => tokio::time::timeout(LONGEST_WAIT, lock.read_owned())
                    .await
                    .ok()
                    .map(Guard::Shared),
            }
        };
        turn
    }

    /// Notes when an answer replaces session `id`, and takes the id back out of
    /// an answer when another request replaced it.
    fn settle(&self, id: &str, cookie: &str, headers: &mut HeaderMap) {
        let session = |value: &HeaderValue| -> Option<String> {
            let (name, rest) = value.to_str().ok()?.split_once('=')?;
            (name == cookie).then(|| rest.split(';').next().unwrap_or_default().to_owned())
        };
        let Some(given) = headers.get_all(SET_COOKIE).iter().find_map(session) else {
            return;
        };
        if given != id {
            // An empty one ends the session; there is no new id to protect.
            if !given.is_empty() {
                self.shard(id).replace(id);
            }
        } else if self.shard(id).was_replaced(id) {
            let kept: Vec<_> = headers
                .get_all(SET_COOKIE)
                .iter()
                .filter(|value| session(value).is_none())
                .cloned()
                .collect();
            headers.remove(SET_COOKIE);
            for value in kept {
                headers.append(SET_COOKIE, value);
            }
        }
    }
}

impl Shard {
    fn replace(&mut self, id: &str) {
        if self.replaced.len() >= self.sweep_at {
            self.replaced.retain(|_, at| at.elapsed() < REMEMBERED);
            self.sweep_at = (self.replaced.len() * 2).max(64);
        }
        self.replaced.insert(id.to_owned(), Instant::now());
    }

    fn was_replaced(&self, id: &str) -> bool {
        self.replaced
            .get(id)
            .is_some_and(|at| at.elapsed() < REMEMBERED)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.guard = None;
        self.lock = None;
        let mut shard = self.turns.shard(&self.id);
        // Another request can only pick the lock up from this map, so one that
        // nobody else holds has no more use.
        if shard
            .turns
            .get(&self.id)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            shard.turns.remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(turns: &Turns) -> usize {
        turns
            .shards
            .iter()
            .map(|shard| lock(shard).turns.len())
            .sum()
    }

    #[tokio::test(start_paused = true)]
    async fn ordinary_requests_of_one_session_never_wait_for_each_other() {
        let turns = Arc::new(Turns::default());
        let started = tokio::time::Instant::now();
        let mut together = Vec::new();
        for _ in 0..50 {
            together.push(turns.take("one".to_owned(), false).await);
        }
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(held(&turns), 1);
        drop(together);
        assert_eq!(held(&turns), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_hangs_holds_up_only_its_own_session_and_not_for_long() {
        let turns = Arc::new(Turns::default());
        let stuck = turns.take("one".to_owned(), true).await;
        let started = tokio::time::Instant::now();
        let waiting: Vec<_> = (0..50)
            .map(|index| {
                let turns = Arc::clone(&turns);
                tokio::spawn(async move { turns.take("one".to_owned(), index % 10 == 0).await })
            })
            .collect();
        for request in waiting {
            assert!(request.await.unwrap().guard.is_none());
        }
        // Side by side: fifty waits are as long as one.
        assert_eq!(started.elapsed(), LONGEST_WAIT);

        // Nobody else's session waits at all.
        let started = tokio::time::Instant::now();
        for index in 0..5_000 {
            assert!(
                turns
                    .take(format!("other{index}"), true)
                    .await
                    .guard
                    .is_some()
            );
        }
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(held(&turns), 1, "only the stuck one is still held");
        drop(stuck);
        assert_eq!(held(&turns), 0);
        assert!(turns.take("one".to_owned(), true).await.guard.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_hangs_up_while_waiting_leaves_nothing_behind() {
        let turns = Arc::new(Turns::default());
        let first = turns.take("one".to_owned(), true).await;
        let waiting = tokio::spawn({
            let turns = Arc::clone(&turns);
            async move { turns.take("one".to_owned(), false).await }
        });
        tokio::task::yield_now().await;
        waiting.abort();
        assert!(waiting.await.is_err());
        drop(first);
        assert_eq!(held(&turns), 0);
        assert!(turns.take("one".to_owned(), true).await.guard.is_some());
    }

    #[test]
    fn only_the_old_id_is_taken_out_of_an_answer() {
        let turns = Turns::default();
        let answer = |session: &str| {
            let mut headers = HeaderMap::new();
            for value in [format!("session={session}; Path=/"), "theme=dark".into()] {
                headers.append(SET_COOKIE, value.parse().unwrap());
            }
            headers
        };
        let cookies = |headers: &HeaderMap| headers.get_all(SET_COOKIE).iter().count();

        let mut same = answer("old");
        turns.settle("old", "session", &mut same);
        assert_eq!(cookies(&same), 2, "nothing replaced it yet");
        let mut moved = answer("new");
        turns.settle("old", "session", &mut moved);
        assert_eq!(cookies(&moved), 2, "the sign-in's own answer");
        turns.settle("old", "session", &mut same);
        assert_eq!(same.get(SET_COOKIE).unwrap(), "theme=dark");
        assert_eq!(cookies(&same), 1);
        let mut later = answer("new");
        turns.settle("new", "session", &mut later);
        assert_eq!(cookies(&later), 2);
    }

    #[test]
    fn replaced_ids_do_not_pile_up() {
        let mut shard = Shard::default();
        let long_ago = Instant::now().checked_sub(REMEMBERED * 2).unwrap();
        for index in 0..1_000 {
            shard.replace(&format!("id{index}"));
            for at in shard.replaced.values_mut() {
                *at = long_ago;
            }
        }
        assert!(shard.replaced.len() <= 64, "{}", shard.replaced.len());
        assert!(!shard.was_replaced("id0"));
        shard.replace("fresh");
        assert!(shard.was_replaced("fresh"));
    }

    /// Whoever waits too long is told to try again, and never goes on with a
    /// session that somebody may be ending.
    #[tokio::test(start_paused = true)]
    async fn a_request_that_waited_too_long_is_refused() {
        use axum::{Extension, Router, body::Body, routing::get};
        use axum_session::{SessionConfig, SessionNullPool};
        use tower::ServiceExt;

        type Visit = Session<SessionNullPool>;
        let layer = async || {
            let store = SessionStore::<SessionNullPool>::new(None, SessionConfig::default());
            SessionLayer::new(store.await.unwrap())
        };
        let app = |layer: &SessionLayer<SessionNullPool>| {
            Router::new()
                .route(
                    "/",
                    get(async |visit: Visit| visit.get("user").unwrap_or(0).to_string()),
                )
                .route(
                    "/sign-in",
                    get(async |visit: Visit, Extension(moves): Extension<Moves>| {
                        visit.set("user", 7);
                        moves.ask(move |can_move| match can_move {
                            true => visit.renew(),
                            false => visit.clear(),
                        });
                    }),
                )
                .layer(layer.clone())
        };
        let ask = async |app: &Router, path: &str, id: &str| {
            let request = Request::builder()
                .uri(path)
                .header(COOKIE, format!("theme=dark; session={id}"))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let cookies = response.headers().get_all(SET_COOKIE).iter().count();
            let status = response.status().as_u16();
            let body = axum::body::to_bytes(response.into_body(), 64);
            let body = String::from_utf8(body.await.unwrap().to_vec()).unwrap();
            (status, cookies > 0, body)
        };

        let first = layer().await;
        let server = app(&first);
        assert_eq!(ask(&server, "/", "one").await, (200, true, "0".into()));
        let stuck = first.turns.take("one".to_owned(), true).await;
        let refused = (503, false, String::new());
        let started = tokio::time::Instant::now();
        assert_eq!(ask(&server, "/", "one").await, refused);
        assert_eq!(started.elapsed(), LONGEST_WAIT);
        assert_eq!(ask(&server, "/sign-in", "one").await, refused);
        assert_eq!(ask(&server, "/", "two").await, (200, true, "0".into()));
        drop(stuck);
        let nobody = ask(&server, "/", "one").await;
        assert_eq!(nobody, (200, true, "0".into()), "signed in on the old id");
        assert_eq!(ask(&server, "/sign-in", "one").await.0, 200);
        assert_eq!(held(&first.turns), 0);

        // The same while the session is still to be read.
        let second = layer().await;
        let server = app(&second);
        let stuck = second.turns.take("one".to_owned(), true).await;
        assert_eq!(ask(&server, "/", "one").await, refused);
        drop(stuck);
        assert_eq!(ask(&server, "/", "one").await.0, 200);
        assert_eq!(held(&second.turns), 0);
    }

    #[test]
    fn a_move_waits_for_the_handler_and_is_made_once() {
        let made = Arc::new(Mutex::new(Vec::new()));
        let ask = |moves: &Moves, name: &'static str| {
            let made = Arc::clone(&made);
            moves.ask(move |_| lock(&made).push(name));
        };
        let moves = Moves::new();
        ask(&moves, "first");
        ask(&moves, "second");
        assert!(lock(&made).is_empty(), "it waits for the handler");
        moves.finish().expect("a move to make")(true);
        assert!(moves.finish().is_none());
        ask(&moves, "late");
        assert_eq!(*lock(&made), ["second", "late"]);
        assert!(Moves::new().finish().is_none());
    }
}
