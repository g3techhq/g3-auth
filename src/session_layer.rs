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
//! An ordinary answer to an API call carries no session cookie, so one that was
//! long under way cannot bring back an account that has since signed out, on this
//! server or another. Page loads carry it, and the answers of requests that signed
//! someone in or out. This layer knows which those are, so an app has no list of
//! routes to keep. Once a week an ordinary answer renews the cookie: an installed
//! app loads no pages from the server, and would be signed out when the cookie
//! from its sign-in runs out, however often it is used.
//!
//! A client that hangs up right after a sign-in can leave the move to its next
//! request, whose answer then carries the new session. Once the move is made and
//! only the answer is lost, the browser is signed out. A sign-in whose handler
//! fails afterwards has moved the session but gives no cookie: the browser's old
//! id is worth nothing, and it is signed out. So sign in last in a handler.
//!
//! The rest holds within one server process. Another server on the same database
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

use crate::user::USER_KEY;
use axum::{
    body::Bytes,
    http::{
        HeaderMap, HeaderValue, Request, Response, StatusCode,
        header::{CACHE_CONTROL, COOKIE, RETRY_AFTER, SET_COOKIE},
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

/// In a session's data: when an API answer last gave its cookie, in seconds.
const GIVEN_KEY: &str = "g3_cookie_given";

/// How often an ordinary API answer renews the cookie.
const RENEW_EVERY: i64 = 7 * 24 * 60 * 60;

/// What an answer says that is one person's.
const PRIVATE: HeaderValue = HeaderValue::from_static("private, no-store");

/// Where server functions and g3-auth's own routes live.
const API: &str = "/api/";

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
/// Answers under `/api/` carry the session cookie only when their request signed
/// someone in or out and did not fail, and once a week to renew it. They are
/// `private, no-store` unless they say themselves how they may be kept. An answer
/// that is `public` never carries it, wherever it comes from: a shared cache
/// would hand it to everybody. The one that finishes a sign-in whose client was
/// cut off carries it and is `private, no-store` instead.
///
/// Session cookies must be unsigned, axum_session's default.
pub struct SessionLayer<T>
where
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    layer: axum_session::SessionLayer<T>,
    store: Arc<SessionStore<T>>,
    turns: Arc<Turns>,
    cookie: Arc<Cookies>,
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
            turns: Arc::new(Turns::default()),
            cookie: Arc::new(Cookies {
                session: store.config.get_session_name(),
                store: store.config.get_store_name(),
            }),
            store: Arc::new(store),
        }
    }
}

/// The names of the cookies axum_session sets with every answer.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Cookies {
    /// Holds the session's id.
    session: String,
    /// Holds whether the visitor agreed to be remembered, for an app that asks.
    store: String,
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
    /// The session id the browser sent.
    sent: Option<String>,
    /// The right to read the session, until it is in memory.
    reading: Option<Turn>,
    /// The right to finish the answer, until its cookies are set.
    ending: Option<Turn>,
    /// The wait for that right ran out.
    too_late: bool,
    /// The request signed someone in or out.
    moved: bool,
    /// The answer may carry the session cookie, also under [`API`].
    gives: bool,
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
    cookie: Arc<Cookies>,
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
        lock(&slot.0).sent = session_id(request.headers(), &self.cookie.session).map(str::to_owned);
        request.extensions_mut().insert(slot.clone());
        let api = request.uri().path().starts_with(API);
        let turns = Arc::clone(&self.turns);
        let cookie = Arc::clone(&self.cookie);

        // In memory, as nearly always, there is nothing to wait for.
        let in_memory = |id: &str, store: &SessionStore<T>| store.verify(id.to_owned()).is_ok();
        let unread = session_id(request.headers(), &cookie.session)
            .filter(|id| !in_memory(id, &self.store))
            .map(str::to_owned);
        let Some(id) = unread else {
            let answer = self.inner.call(request);
            return Box::pin(
                async move { Ok(settled(answer.await?, &slot, &turns, &cookie, api)) },
            );
        };

        let store = Arc::clone(&self.store);
        let next = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, next);
        Box::pin(async move {
            let turn = turns.take(id.clone(), true).await;
            if in_memory(&id, &store) {
                // Another request read it meanwhile. This one gives its turn
                // back, or it would wait for itself when it is answered.
                drop(turn);
            } else {
                if turn.guard.is_none() {
                    // Reading it beside the request that hangs could undo
                    // what that one is about to change.
                    return Ok(try_again());
                }
                lock(&slot.0).reading = Some(turn);
            }
            let answer = inner.call(request).await?;
            Ok(settled(answer, &slot, &turns, &cookie, api))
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
    cookie: &Cookies,
    api: bool,
) -> Response<R> {
    let mut finished = false;
    let (ending, too_late, moved, gives) = {
        let mut held = lock(&slot.0);
        (held.ending.take(), held.too_late, held.moved, held.gives)
    };
    if too_late {
        return try_again();
    }
    if let Some(turn) = ending {
        // A move this request did not ask for: the one that did was cut off
        // before axum_session made it. Only this answer has the new id, so it
        // is given whatever became of the request.
        finished = !moved
            && session_given(cookie, response.headers())
                .is_some_and(|given| !given.is_empty() && given != turn.id);
        turns.settle(&turn.id, cookie, response.headers_mut());
    }
    if finished {
        // Nobody else gets the new id, so this answer is theirs alone, also
        // when it is one that a shared cache may otherwise keep.
        if is_public(response.headers()) {
            response.headers_mut().insert(CACHE_CONTROL, PRIVATE);
        }
    } else if is_public(response.headers()) || (api && !gives) {
        drop_session(cookie, response.headers_mut());
    }
    if api {
        response
            .headers_mut()
            .entry(CACHE_CONTROL)
            .or_insert(PRIVATE);
    }
    response
}

/// Whether an answer says that a shared cache may keep it.
fn is_public(headers: &HeaderMap) -> bool {
    headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case("public"))
}

/// The session id an answer gives.
fn session_given<'a>(cookie: &Cookies, headers: &'a HeaderMap) -> Option<&'a str> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .find_map(|value| given_session(&cookie.session, value))
}

/// The session id that a `Set-Cookie` value gives, if it is about `cookie`.
fn given_session<'a>(cookie: &str, value: &'a HeaderValue) -> Option<&'a str> {
    let (name, rest) = value.to_str().ok()?.split_once('=')?;
    (name == cookie).then(|| rest.split(';').next().unwrap_or_default())
}

/// Takes axum_session's cookies out of an answer, and leaves every other one.
fn drop_session(cookie: &Cookies, headers: &mut HeaderMap) {
    let its = |value: &HeaderValue| {
        given_session(&cookie.session, value).is_some()
            || given_session(&cookie.store, value).is_some()
    };
    let (session, others): (Vec<_>, Vec<_>) =
        headers.get_all(SET_COOKIE).iter().cloned().partition(its);
    if session.is_empty() {
        return;
    }
    headers.remove(SET_COOKIE);
    for value in others {
        headers.append(SET_COOKIE, value);
    }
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
        let session = request.extensions().get::<Session<T>>().cloned();
        let moves = Moves::new();
        request.extensions_mut().insert(moves.clone());
        let turns = Arc::clone(&self.turns);
        let answer = self.inner.call(request);
        Box::pin(async move {
            let response = answer.await?;
            if let (Some(slot), Some(session)) = (slot, session) {
                let id = session.get_session_id();
                let make = moves.finish();
                let moved = make.is_some();
                let turn = turns.take(id.clone(), moved).await;
                let alone = turn.guard.is_some();
                if let Some(make) = make {
                    // From here axum_session makes the move for this request,
                    // and no other one of this session is looking.
                    make(alone);
                }
                // One at a time, or requests that end together would all renew it.
                let _looking = turns.shard(&id);
                let mut held = lock(&slot.0);
                held.too_late = !alone;
                held.moved = moved;
                // Only an answer that can carry the cookie may use up the week.
                let status = response.status();
                held.gives = alone
                    && (status.is_success() || status.is_redirection())
                    && !is_public(response.headers())
                    && (moved || held.sent == Some(id))
                    && gives(&session, moved);
                held.ending = Some(turn);
            }
            Ok(response)
        })
    }
}

/// Whether an answer that can carry the session cookie is to: when its request
/// signed someone in or out (`moved`), and once a week while someone is signed
/// in. Noted with the session, so all servers count together.
fn gives<T>(session: &Session<T>, moved: bool) -> bool
where
    T: DatabasePool + Clone + fmt::Debug + Sync + Send + 'static,
{
    if session.get::<String>(USER_KEY).is_none() {
        return moved;
    }
    let now = chrono::Utc::now().timestamp();
    let given = session.get::<i64>(GIVEN_KEY).unwrap_or_default();
    let due = moved || now - given >= RENEW_EVERY;
    if due {
        session.set(GIVEN_KEY, now);
    }
    due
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
    fn settle(&self, id: &str, cookie: &Cookies, headers: &mut HeaderMap) {
        let Some(given) = session_given(cookie, headers) else {
            return;
        };
        if given != id {
            // An empty one ends the session; there is no new id to protect.
            if !given.is_empty() {
                self.shard(id).replace(id);
            }
        } else if self.shard(id).was_replaced(id) {
            drop_session(cookie, headers);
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
    use axum_session::DatabaseError;
    use std::sync::atomic::Ordering::Relaxed;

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
        let names = Cookies {
            session: "session".into(),
            store: "store".into(),
        };
        let answer = |session: &str| {
            let mut headers = HeaderMap::new();
            for value in [format!("session={session}; Path=/"), "theme=dark".into()] {
                headers.append(SET_COOKIE, value.parse().unwrap());
            }
            headers
        };
        let cookies = |headers: &HeaderMap| headers.get_all(SET_COOKIE).iter().count();

        let mut same = answer("old");
        turns.settle("old", &names, &mut same);
        assert_eq!(cookies(&same), 2, "nothing replaced it yet");
        let mut moved = answer("new");
        turns.settle("old", &names, &mut moved);
        assert_eq!(cookies(&moved), 2, "the sign-in's own answer");
        turns.settle("old", &names, &mut same);
        assert_eq!(same.get(SET_COOKIE).unwrap(), "theme=dark");
        assert_eq!(cookies(&same), 1);
        let mut later = answer("new");
        turns.settle("new", &names, &mut later);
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

    /// The requests of a page that arrive together while their session is not
    /// in memory: after a restart, or right after the account was deleted.
    #[tokio::test(start_paused = true)]
    async fn requests_that_waited_for_the_session_to_be_read_are_answered_at_once() {
        use axum::{Router, body::Body, routing::get};
        use axum_session::{SessionConfig, SessionNullPool};
        use tower::ServiceExt;

        let store = SessionStore::<SessionNullPool>::new(None, SessionConfig::default());
        let layer = SessionLayer::new(store.await.unwrap());
        let server = Router::new()
            .route("/", get(async || "page"))
            .layer(layer.clone());
        let started = tokio::time::Instant::now();
        let reading = layer.turns.take("one".to_owned(), true).await;
        let together: Vec<_> = (0..5)
            .map(|_| {
                let request = Request::builder()
                    .uri("/")
                    .header(COOKIE, "session=one")
                    .body(Body::empty())
                    .unwrap();
                tokio::spawn(server.clone().oneshot(request))
            })
            .collect();
        tokio::task::yield_now().await;
        drop(reading);
        for answer in together {
            assert_eq!(answer.await.unwrap().unwrap().status(), 200);
        }
        assert_eq!(started.elapsed(), Duration::ZERO, "nobody waited");
        assert_eq!(held(&layer.turns), 0);
    }

    #[tokio::test]
    async fn an_api_answer_changes_the_session_cookie_only_to_sign_in_or_out() {
        use axum::{Extension, Router, body::Body, extract::Path, routing::get};
        use axum_session::{SessionConfig, SessionNullPool};
        use tower::ServiceExt;

        let store = SessionStore::<SessionNullPool>::new(None, SessionConfig::default());
        let layer = SessionLayer::new(store.await.unwrap());
        let answer = |status: u16| {
            let status = StatusCode::from_u16(status).unwrap();
            (status, [(SET_COOKIE, "theme=dark")])
        };
        let ordinary = get(async move |Path(status): Path<u16>| answer(status));
        let signs_in = get(
            async move |Path(status): Path<u16>,
                        visit: Session<SessionNullPool>,
                        Extension(moves): Extension<Moves>| {
                moves.ask(move |_| visit.renew());
                answer(status)
            },
        );
        let server = Router::new()
            .route("/page/{status}", ordinary.clone())
            .route("/api/v1/plans/{status}", ordinary)
            .route("/api/v1/sign_in/{status}", signs_in)
            .route(
                "/api/public",
                get(async || [(CACHE_CONTROL, "public, max-age=60")]),
            )
            .layer(layer);
        let ask = async |path: &str, cookie: &str| {
            let request = Request::builder()
                .uri(path)
                .header(COOKIE, cookie)
                .body(Body::empty())
                .unwrap();
            let response = server.clone().oneshot(request).await.unwrap();
            let cookies = response.headers().get_all(SET_COOKIE).iter();
            let (session, others): (Vec<_>, Vec<_>) = cookies
                .cloned()
                .partition(|value| !value.to_str().unwrap().starts_with("theme="));
            let kept = response.headers().get(CACHE_CONTROL).cloned();
            let kept = kept.map(|value| value.to_str().unwrap().to_owned());
            (session.len() / 2, others.len(), kept)
        };

        let private = Some("private, no-store".to_owned());
        for cookie in ["theme=dark", "session=one"] {
            for status in [200, 303, 400, 500] {
                let plans = ask(&format!("/api/v1/plans/{status}"), cookie).await;
                assert_eq!(plans, (0, 1, private.clone()), "{status}");
                let signed_in = usize::from(status < 400);
                let sign_in = ask(&format!("/api/v1/sign_in/{status}"), cookie).await;
                assert_eq!(sign_in, (signed_in, 1, private.clone()), "{status}");
            }
        }
        assert_eq!(ask("/page/200", "theme=dark").await, (1, 1, None));
        let public = Some("public, max-age=60".to_owned());
        assert_eq!(ask("/api/public", "session=two").await, (0, 0, public));
    }

    /// An installed app has only API answers to keep its cookie alive.
    #[tokio::test]
    async fn an_api_answer_renews_the_cookie_of_a_signed_in_session_once_a_week() {
        use axum::{Extension, Router, body::Body, routing::get};
        use axum_session::{SessionConfig, SessionNullPool};
        use tower::ServiceExt;

        type Visit = Session<SessionNullPool>;
        let store = SessionStore::<SessionNullPool>::new(None, SessionConfig::default());
        let sign_in = async |visit: Visit, Extension(moves): Extension<Moves>| {
            visit.set(USER_KEY, "someone".to_owned());
            moves.ask(move |_| visit.renew());
        };
        let a_week_later = async |visit: Visit| {
            let given: i64 = visit.get(GIVEN_KEY).unwrap_or_default();
            visit.set(GIVEN_KEY, given - RENEW_EVERY);
        };
        let server = Router::new()
            .route("/api/v1/sign_in", get(sign_in))
            .route("/api/v1/plans", get(async || "plans"))
            .route("/api/v1/a_week_later", get(a_week_later))
            .layer(SessionLayer::new(store.await.unwrap()));
        // The session the answer gives, if any.
        let ask = async |path: &str, session: &str| {
            let request = Request::builder()
                .uri(format!("/api/v1/{path}"))
                .header(COOKIE, format!("session={session}"))
                .body(Body::empty())
                .unwrap();
            let response = server.clone().oneshot(request).await.unwrap();
            let cookies = response.headers().get_all(SET_COOKIE).iter();
            let mut given = cookies.filter_map(|value| given_session("session", value));
            given.next().map(str::to_owned)
        };

        let visitor = "11111111-1111-4111-8111-111111111111";
        assert_eq!(ask("a_week_later", visitor).await, None, "nobody to keep");
        let signed_in = ask("sign_in", visitor).await.expect("a session");
        assert_ne!(signed_in, visitor);
        assert_eq!(ask("plans", &signed_in).await, None);
        let renewed = ask("a_week_later", &signed_in).await;
        assert_eq!(renewed.as_ref(), Some(&signed_in));
        assert_eq!(ask("plans", &signed_in).await, None);
        // Signed out elsewhere meanwhile: the old id is not given back.
        let elsewhere = ask("sign_in", &signed_in).await.expect("a session");
        assert_ne!(elsewhere, signed_in);
        assert_eq!(ask("a_week_later", &signed_in).await, None);
    }

    /// A database that never answers one delete, which is part of a move.
    #[derive(Clone, Debug, Default)]
    struct Hangs(Arc<std::sync::atomic::AtomicBool>);

    #[async_trait::async_trait]
    impl DatabasePool for Hangs {
        async fn initiate(&self, _: &str) -> Result<(), DatabaseError> {
            Ok(())
        }
        async fn count(&self, _: &str) -> Result<i64, DatabaseError> {
            Ok(0)
        }
        async fn store(&self, _: &str, _: &str, _: i64, _: &str) -> Result<(), DatabaseError> {
            Ok(())
        }
        async fn load(&self, _: &str, _: &str) -> Result<Option<String>, DatabaseError> {
            Ok(None)
        }
        async fn delete_one_by_id(&self, _: &str, _: &str) -> Result<(), DatabaseError> {
            if self.0.swap(false, Relaxed) {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
        async fn exists(&self, _: &str, _: &str) -> Result<bool, DatabaseError> {
            Ok(false)
        }
        async fn delete_by_expiry(&self, _: &str) -> Result<Vec<String>, DatabaseError> {
            Ok(Vec::new())
        }
        async fn delete_all(&self, _: &str) -> Result<(), DatabaseError> {
            Ok(())
        }
        async fn get_ids(&self, _: &str) -> Result<Vec<String>, DatabaseError> {
            Ok(Vec::new())
        }
        fn auto_handles_expiry(&self) -> bool {
            false
        }
    }

    /// Its answer has the only copy of the new id, whatever kind of answer it is.
    #[tokio::test(start_paused = true)]
    async fn the_next_answer_finishes_a_sign_in_whose_client_went_away() {
        use axum::{Extension, Router, body::Body, extract::Path, routing::get};
        use axum_session::SessionConfig;
        use tower::ServiceExt;

        type Visit = Session<Hangs>;
        const PUBLIC: &str = "public, max-age=60";
        let database = Hangs::default();
        let store = SessionStore::new(Some(database.clone()), SessionConfig::default());
        let sign_in = async |Path(name): Path<String>, visit: Visit, moves: Extension<Moves>| {
            visit.set(USER_KEY, name);
            moves.ask(move |_| visit.renew());
        };
        let name = |visit: Visit| visit.get::<String>(USER_KEY).unwrap_or_default();
        let who = async move |visit: Visit| name(visit);
        let news = async move |visit: Visit| ([(CACHE_CONTROL, PUBLIC)], name(visit));
        let server = Router::new()
            .route("/api/sign_in/{name}", get(sign_in))
            .route("/api/who", get(who))
            .route("/api/news", get(news))
            .layer(SessionLayer::new(store.await.unwrap()));
        let send = |path: &str, session: &str| {
            let request = Request::builder()
                .uri(path)
                .header(COOKIE, format!("session={session}"));
            server.clone().oneshot(request.body(Body::empty()).unwrap())
        };
        // The session an answer gives, who may keep it, and who is signed in.
        let ask = async |path: &str, session: &str| {
            let (head, body) = send(path, session).await.unwrap().into_parts();
            let cookies = head.headers.get_all(SET_COOKIE).iter();
            let mut given = cookies.filter_map(|value| given_session("session", value));
            let kept = head.headers[CACHE_CONTROL].to_str().unwrap().to_owned();
            let body = axum::body::to_bytes(body, 100).await.unwrap();
            let name = String::from_utf8(body.to_vec()).unwrap();
            (given.next().map(str::to_owned), kept, name)
        };

        for path in ["/api/who", "/api/news"] {
            let guest = ask("/api/sign_in/guest", "none").await.0.expect("a guest");
            let (given, kept, name) = ask("/api/news", &guest).await;
            assert_eq!(
                (given, kept.as_str(), name.as_str()),
                (None, PUBLIC, "guest")
            );

            database.0.store(true, Relaxed);
            let cut_off = send("/api/sign_in/member", &guest);
            let waited = tokio::time::timeout(Duration::from_secs(1), cut_off).await;
            assert!(waited.is_err(), "the client goes away during the move");

            let (given, kept, name) = ask(path, &guest).await;
            assert_eq!(
                (kept.as_str(), name.as_str()),
                ("private, no-store", "member")
            );
            let given = given.expect("the new session");
            assert_ne!(given, guest);
            assert_eq!(ask("/api/who", &given).await.2, "member");
        }
    }

    /// Only an answer that can carry the cookie uses up the week, and none holds
    /// the session once it is given: a live feed goes on for hours.
    #[tokio::test(start_paused = true)]
    async fn an_answer_that_cannot_carry_the_cookie_leaves_the_renewal_to_another() {
        use axum::{Extension, Router, body::Body, extract::Path, routing::get};
        use axum_session::{SessionConfig, SessionNullPool};
        use tower::ServiceExt;

        type Visit = Session<SessionNullPool>;
        const PUBLIC: [(axum::http::HeaderName, &str); 1] =
            [(CACHE_CONTROL, "public, max-age=60, s-maxage=300")];
        let store = SessionStore::<SessionNullPool>::new(None, SessionConfig::default());
        let layer = SessionLayer::new(store.await.unwrap());
        let sign_in = async |visit: Visit, Extension(moves): Extension<Moves>| {
            visit.set(USER_KEY, "someone".to_owned());
            moves.ask(move |_| visit.renew());
        };
        // A page load, which gives the cookie anyway and notes nothing.
        let long_ago = async |visit: Visit| {
            visit.set(GIVEN_KEY, 0_i64);
            PUBLIC
        };
        let publicly = async |visit: Visit, Extension(moves): Extension<Moves>| {
            moves.ask(move |_| visit.renew());
            PUBLIC
        };
        let status = async |Path(status): Path<u16>| StatusCode::from_u16(status).unwrap();
        let server = Router::new()
            .route("/sign_in", get(sign_in))
            .route("/news", get(long_ago))
            .route("/api/public_sign_in", get(publicly))
            .route("/api/public", get(async || PUBLIC))
            .route("/api/status/{status}", get(status))
            .route("/api/plans", get(async || "plans"))
            .layer(layer.clone());
        let ask = async |path: &str, session: &str| {
            let request = Request::builder()
                .uri(path)
                .header(COOKIE, format!("session={session}"))
                .body(Body::empty())
                .unwrap();
            let response = server.clone().oneshot(request).await.unwrap();
            let cookies = response.headers().get_all(SET_COOKIE).iter();
            let mut given = cookies.filter_map(|value| given_session("session", value));
            let given = given.next().map(str::to_owned);
            (given, response)
        };

        let started = tokio::time::Instant::now();
        let signed_in = ask("/sign_in", "one").await.0.expect("a session");
        assert_eq!(ask("/api/plans", &signed_in).await.0, None, "just given");
        for path in [
            "/news",
            "/api/public",
            "/api/status/101",
            "/api/status/404",
            "/api/status/500",
        ] {
            // Its body is not read yet, as of one that is still being sent.
            let (given, unread) = ask(path, &signed_in).await;
            assert_eq!(given, None, "{path}");
            assert_eq!(held(&layer.turns), 0, "{path} holds nothing");
            drop(unread);
        }
        let renewed = ask("/api/plans", &signed_in).await.0;
        assert_eq!(renewed.as_ref(), Some(&signed_in), "still to be renewed");
        assert_eq!(ask("/api/plans", &signed_in).await.0, None);
        // A cache would hand it to everybody, so not even a sign-in.
        assert_eq!(ask("/api/public_sign_in", &signed_in).await.0, None);
        assert_eq!(started.elapsed(), Duration::ZERO);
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
