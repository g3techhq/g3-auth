//! Requests from one browser that overlap a sign-in, with the order forced.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::{Extension, State},
    http::Request,
    response::Response,
    routing::get,
};
use axum_session::{SessionConfig, SessionStore};
use axum_session_auth::AuthConfig;
use surrealdb::{
    Surreal,
    engine::local::{Db, Mem},
};
use tokio::sync::Semaphore;
use tower::ServiceExt;

use crate::{AuthSessionLayer, AuthUser, SessionContext, SessionLayer, SurrealSessionPool};

enum TestUser {}
impl AuthUser for TestUser {}

/// Where a request waits until the test lets it go on, and tells that it got
/// there.
#[derive(Clone)]
struct Gate {
    reached: Arc<Semaphore>,
    open: Arc<Semaphore>,
}

impl Gate {
    fn new() -> Self {
        Self {
            reached: Arc::new(Semaphore::new(0)),
            open: Arc::new(Semaphore::new(0)),
        }
    }

    async fn pass(&self) {
        self.reached.add_permits(1);
        self.open.acquire().await.unwrap().forget();
    }

    async fn reached(&self) {
        self.reached.acquire().await.unwrap().forget();
    }

    fn open(&self) {
        self.open.add_permits(1);
    }
}

/// A [`Gate`] for the first who comes; everyone after it just passes.
#[derive(Clone)]
pub(crate) struct Once(Arc<Mutex<Option<Gate>>>);

impl Once {
    pub(crate) async fn pass(&self) {
        let gate = self.0.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.pass().await;
        }
    }
}

type Context = SessionContext<TestUser, Db>;

/// Signs in, then waits, as a sign-in that still has work to do.
async fn sign_in(State((gate, _)): State<(Gate, Gate)>, context: Context) -> &'static str {
    context.auth_session.login_user("member1".to_owned());
    gate.pass().await;
    "signed in"
}

/// Anything else the page asks for.
async fn other(State((_, gate)): State<(Gate, Gate)>) -> &'static str {
    gate.pass().await;
    "other"
}

async fn sign_out(State((gate, _)): State<(Gate, Gate)>, context: Context) -> &'static str {
    context.auth_session.logout_user();
    gate.pass().await;
    "signed out"
}

/// Signs in as somebody else, on a session that may be signed in already.
async fn switch(State((gate, _)): State<(Gate, Gate)>, context: Context) -> &'static str {
    context.auth_session.login_user("member2".to_owned());
    gate.pass().await;
    "switched"
}

/// A new password, as a reset link sets one: every other session ends.
#[cfg(feature = "email")]
async fn new_password(State((gate, _)): State<(Gate, Gate)>, context: Context) -> &'static str {
    let changed = context
        .db
        .query("UPDATE user:member1 SET session_epoch += 1;");
    changed.await.unwrap().check().unwrap();
    crate::email::start_session(&context.auth_session, "member1".to_owned(), 1);
    gate.pass().await;
    "changed"
}

async fn delete_account(State((gate, _)): State<(Gate, Gate)>, context: Context) -> &'static str {
    let deleted = context.db.query("DELETE user:member1;");
    deleted.await.unwrap().check().unwrap();
    context.auth_session.logout_user();
    gate.pass().await;
    "deleted"
}

async fn whoami(context: Context) -> String {
    context.session_user.id
}

/// The app, the gate of its sign-in and the gate of its other request.
async fn app() -> (Router, Gate, Gate) {
    server(&database().await, None).await
}

async fn database() -> Arc<Surreal<Db>> {
    let db = Surreal::new::<Mem>(()).await.unwrap();
    db.use_ns("test").use_db("test").await.unwrap();
    db.query(crate::SESSIONS_SCHEMA)
        .query("CREATE user:member1 SET display_name = 'Member', session_epoch = 0;")
        .query("CREATE user:member2 SET display_name = 'Other', session_epoch = 0;")
        .await
        .unwrap()
        .check()
        .unwrap();
    Arc::new(db)
}

/// A server that has just started, so no session is in its memory. `hold`
/// stops the first session it reads, with the copy in hand.
async fn server(db: &Arc<Surreal<Db>>, hold: Option<&Gate>) -> (Router, Gate, Gate) {
    let mut pool = SurrealSessionPool::new(Arc::clone(db));
    pool.hold_load = hold.map(|gate| Once(Arc::new(Mutex::new(Some(gate.clone())))));
    let store = SessionStore::new(Some(pool), SessionConfig::default().with_secure(false))
        .await
        .unwrap();
    let gates = (Gate::new(), Gate::new());
    let app = Router::new()
        .route("/sign-in", get(sign_in))
        .route("/sign-out", get(sign_out))
        .route("/switch", get(switch))
        .route("/delete-account", get(delete_account))
        .route("/other", get(other))
        .route("/whoami", get(whoami));
    #[cfg(feature = "email")]
    let app = app.route("/new-password", get(new_password));
    let app = app.with_state(gates.clone());
    #[cfg(feature = "email")]
    let app = app.layer(axum::middleware::from_fn_with_state(
        Arc::clone(db),
        crate::email::enforce_credential_epoch::<TestUser, Db>,
    ));
    let app = app
        .layer(Extension(Arc::clone(db)))
        .layer(
            AuthSessionLayer::<TestUser, Db>::new(Some(crate::DbPool::from(Arc::clone(db))))
                // As the apps have it: the account is read on every request.
                .with_config(AuthConfig::<String>::default().set_cache(false)),
        )
        .layer(SessionLayer::new(store));
    (app, gates.0, gates.1)
}

/// A browser: one cookie jar, which every answer writes to as it arrives.
#[derive(Clone, Default)]
struct Browser {
    session: Option<String>,
}

impl Browser {
    fn request(&self, path: &str) -> Request<Body> {
        let mut request = Request::builder().uri(path);
        if let Some(session) = &self.session {
            request = request.header("cookie", format!("session={session}"));
        }
        request.body(Body::empty()).unwrap()
    }

    fn receive(&mut self, response: &Response) {
        for cookie in response.headers().get_all("set-cookie") {
            if let Some(rest) = cookie.to_str().unwrap().strip_prefix("session=") {
                self.session = Some(rest.split(';').next().unwrap().to_owned());
            }
        }
    }

    async fn who(&mut self, app: &Router) -> String {
        let response = app.clone().oneshot(self.request("/whoami")).await.unwrap();
        self.receive(&response);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }
}

#[tokio::test]
async fn a_request_that_ends_during_a_sign_in_does_not_take_its_session() {
    let (app, sign_in, other) = app().await;
    let mut browser = Browser::default();
    assert_eq!(browser.who(&app).await, "");

    let first = tokio::spawn(app.clone().oneshot(browser.request("/sign-in")));
    sign_in.reached().await;
    let second = tokio::spawn(app.clone().oneshot(browser.request("/other")));
    other.reached().await;
    other.open();
    let second = second.await.unwrap().unwrap();
    let mut bystander = Browser::default();
    bystander.receive(&second);
    sign_in.open();
    let first = first.await.unwrap().unwrap();

    browser.receive(&second);
    browser.receive(&first);
    assert_eq!(browser.who(&app).await, "member1", "the sign-in was lost");
    assert_eq!(
        bystander.who(&app).await,
        "",
        "only the sign-in's own answer may carry the new session"
    );
}

#[tokio::test]
async fn a_request_that_ends_after_a_sign_in_does_not_bring_the_old_session_back() {
    let (app, sign_in, other) = app().await;
    let mut browser = Browser::default();
    assert_eq!(browser.who(&app).await, "");

    let second = tokio::spawn(app.clone().oneshot(browser.request("/other")));
    other.reached().await;
    let first = tokio::spawn(app.clone().oneshot(browser.request("/sign-in")));
    sign_in.reached().await;
    sign_in.open();
    browser.receive(&first.await.unwrap().unwrap());
    other.open();
    browser.receive(&second.await.unwrap().unwrap());
    assert_eq!(browser.who(&app).await, "member1", "the sign-in was lost");
}

#[tokio::test]
async fn many_requests_around_a_sign_in_all_end_and_it_holds() {
    let (app, sign_in, other) = app().await;
    let mut browser = Browser::default();
    assert_eq!(browser.who(&app).await, "");

    // Every answer reaches the browser the moment it is made.
    let jar = Arc::new(Mutex::new(browser));
    let send = |path: &'static str| {
        let (app, jar) = (app.clone(), Arc::clone(&jar));
        let request = jar.lock().unwrap().request(path);
        tokio::spawn(async move {
            let response = app.oneshot(request).await.unwrap();
            jar.lock().unwrap().receive(&response);
        })
    };
    let mut requests: Vec<_> = (0..25).map(|_| send("/other")).collect();
    for _ in 0..25 {
        other.reached().await;
    }
    let first = send("/sign-in");
    // Sent before the new cookie arrives, and handled after it was made.
    requests.push(send("/other"));
    sign_in.reached().await;
    // Half end while the sign-in is being answered, and half after it.
    other.open.add_permits(12);
    sign_in.open();
    first.await.unwrap();
    other.open.add_permits(100);
    for request in requests {
        request.await.unwrap();
    }
    let mut browser = std::mem::take(&mut *jar.lock().unwrap());
    assert_eq!(browser.who(&app).await, "member1", "the sign-in was lost");
}

#[tokio::test]
async fn a_sign_out_is_not_undone_by_a_request_that_ends_later() {
    let (app, sign_in, other) = app().await;
    let mut browser = Browser::default();
    sign_in.open();
    let response = app
        .clone()
        .oneshot(browser.request("/sign-in"))
        .await
        .unwrap();
    browser.receive(&response);
    assert_eq!(browser.who(&app).await, "member1");

    let second = tokio::spawn(app.clone().oneshot(browser.request("/other")));
    other.reached().await;
    let signed_in = browser.session.clone();
    sign_in.open();
    let response = app
        .clone()
        .oneshot(browser.request("/sign-out"))
        .await
        .unwrap();
    browser.receive(&response);
    other.open();
    browser.receive(&second.await.unwrap().unwrap());
    assert_ne!(browser.session, signed_in, "the old id came back");
    assert_eq!(browser.who(&app).await, "");
    let mut old = Browser { session: signed_in };
    assert_eq!(old.who(&app).await, "", "the old id still signs in");
}

/// One browser sends `act` while another request of it still reads the session
/// from the database, on a server that has just started. Returns the browser
/// and what is left of the session it had, for each order they can end in.
async fn beside_a_copy(signed_in: bool, act: &'static str) -> Vec<(Router, Browser, Browser)> {
    let mut results = Vec::new();
    for ends_first in [true, false] {
        let db = database().await;
        let (app, gate, _) = server(&db, None).await;
        let mut browser = Browser::default();
        browser.who(&app).await;
        if signed_in {
            gate.open();
            let answer = app.oneshot(browser.request("/sign-in")).await.unwrap();
            browser.receive(&answer);
        }
        let before = browser.clone();

        let reading = Gate::new();
        let (app, gate, other) = server(&db, Some(&reading)).await;
        let second = tokio::spawn(app.clone().oneshot(browser.request("/other")));
        reading.reached().await;
        if ends_first {
            gate.open();
        }
        let first = tokio::spawn(app.clone().oneshot(browser.request(act)));
        // Long enough to get as far as it can while the other one reads.
        tokio::time::sleep(Duration::from_millis(100)).await;
        reading.open();
        other.reached().await;
        if !ends_first {
            gate.open();
        }
        browser.receive(&first.await.unwrap().unwrap());
        other.open();
        browser.receive(&second.await.unwrap().unwrap());
        results.push((app, browser, before));
    }
    results
}

#[tokio::test]
async fn a_copy_still_being_read_does_not_undo_a_sign_in() {
    for (app, mut browser, mut old) in beside_a_copy(false, "/sign-in").await {
        assert_eq!(browser.who(&app).await, "member1", "the sign-in was lost");
        assert_eq!(old.who(&app).await, "", "the old id signs in too");
    }
}

#[tokio::test]
async fn a_copy_still_being_read_does_not_undo_a_sign_out() {
    for (app, mut browser, mut old) in beside_a_copy(true, "/sign-out").await {
        assert_eq!(browser.who(&app).await, "", "still signed in");
        assert_eq!(old.who(&app).await, "", "the old id still signs in");
    }
}

#[tokio::test]
async fn a_copy_still_being_read_does_not_bring_the_other_person_back() {
    for (app, mut browser, mut old) in beside_a_copy(true, "/switch").await {
        assert_eq!(browser.who(&app).await, "member2");
        assert_eq!(old.who(&app).await, "", "the old id still signs in");
    }
}

#[cfg(feature = "email")]
#[tokio::test]
async fn a_copy_still_being_read_does_not_outlive_the_old_password() {
    for (app, mut browser, mut old) in beside_a_copy(true, "/new-password").await {
        assert_eq!(browser.who(&app).await, "member1", "signed out themselves");
        assert_eq!(old.who(&app).await, "", "the old password's session lives");
    }
}

#[tokio::test]
async fn a_copy_still_being_read_does_not_outlive_the_account() {
    for (app, mut browser, mut old) in beside_a_copy(true, "/delete-account").await {
        assert_eq!(browser.who(&app).await, "");
        assert_eq!(old.who(&app).await, "");
    }
}

/// Ten requests of a returning visitor are not made to wait for each other's
/// handlers, and one that goes away while it reads the session frees the rest.
#[tokio::test]
async fn a_page_that_loads_ten_things_gets_them_all() {
    let db = database().await;
    let (app, gate, _) = server(&db, None).await;
    let mut browser = Browser::default();
    gate.open();
    let answer = app.oneshot(browser.request("/sign-in")).await.unwrap();
    browser.receive(&answer);

    let reading = Gate::new();
    let (app, _, other) = server(&db, Some(&reading)).await;
    let gone = tokio::spawn(app.clone().oneshot(browser.request("/other")));
    reading.reached().await;
    let page: Vec<_> = (0..10)
        .map(|_| tokio::spawn(app.clone().oneshot(browser.request("/other"))))
        .collect();
    gone.abort();
    // All ten are in their handlers together.
    for _ in 0..10 {
        other.reached().await;
    }
    other.open.add_permits(10);
    for answer in page {
        assert_eq!(answer.await.unwrap().unwrap().status(), 200);
    }
    assert_eq!(browser.who(&app).await, "member1");
}
