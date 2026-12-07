use std::{
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::{Form, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::post,
};
use surrealdb::{Connection, Surreal};
use surrealdb_types::SurrealValue;

use super::{
    GOOGLE_CALLBACK_PATH, GOOGLE_PREPARE_PATH, GoogleCallback, GooglePrepared, GoogleSignedIn,
};
use crate::{AuthUser, PublicEndpoint, SessionContext, SignInContext, sign_in};

// The callback is how a signed-out visitor becomes signed in, so the guard
// has to let it through. Registered here, beside the route, so that mounting
// the router and opening the path are one decision.
inventory::submit!(PublicEndpoint::new(GOOGLE_CALLBACK_PATH));
// Public so a signed-out page clears a link a previous visitor of the same
// browser left behind. Without a session it records nothing.
inventory::submit!(PublicEndpoint::new(GOOGLE_PREPARE_PATH));

/// Carries the sign-in link's token across Google's cross-site post, which the
/// session cookie does not reach. `SameSite=None` so it rides along with that
/// post; `HttpOnly` and scoped to the callback, the only reader.
const LINK_COOKIE: &str = "g3_google_link";

/// The link behind the cookie expires after an hour too.
const LINK_MAX_AGE: u32 = 3600;

fn link_cookie(token: &str, max_age: u32) -> String {
    format!(
        "{LINK_COOKIE}={token}; Max-Age={max_age}; Path={GOOGLE_CALLBACK_PATH}; HttpOnly; Secure; SameSite=None"
    )
}

/// Who Google says the visitor is. Only `subject` is guaranteed; the rest is
/// whatever the account shares.
#[derive(Clone, Debug)]
pub struct GoogleIdentity {
    /// Google's stable account id (`sub`). Key accounts on this, never on
    /// the email, which can change.
    pub subject: String,
    /// The account's email, if shared.
    pub email: Option<String>,
    /// Whether Google has verified [`email`](Self::email).
    pub email_verified: bool,
    /// The display name, if shared.
    pub name: Option<String>,
    /// A profile picture URL, if shared.
    pub picture: Option<String>,
}

/// The account a Google identity maps to.
#[derive(Clone, Debug)]
pub struct GoogleAccount {
    /// The account record's key (`k3j2h1` for `user:k3j2h1`), which the
    /// session stores.
    pub user_id: String,
    /// Whether the account was created by this sign-in, which sends the
    /// visitor to [`GoogleConfig`]'s new-account path to finish a profile.
    pub is_new: bool,
}

/// Finds or creates the app's account for a verified Google identity. This is
/// the one app-specific part: the account table's required fields are the
/// app's.
#[async_trait]
pub trait GoogleAccounts<C: Connection>: Send + Sync + 'static {
    /// The account for `identity`, created if there is none yet. Look it up
    /// by [`GoogleIdentity::subject`], and bind values rather than formatting
    /// them into the query.
    async fn find_or_create(
        &self,
        db: &Surreal<C>,
        identity: GoogleIdentity,
    ) -> anyhow::Result<GoogleAccount>;

    /// The account for `identity`, knowing who was signed in when the sign-in
    /// started. Defaults to [`find_or_create`](Self::find_or_create).
    ///
    /// Override it to keep a guest's account: when no account has this
    /// identity yet and [`SignInContext::signed_in_user`] is a guest, attach
    /// the identity to that account and return it with `is_new: false`. When
    /// another account already has the identity, sign into that one and leave
    /// the guest as it is.
    async fn find_link_or_create(
        &self,
        db: &Surreal<C>,
        identity: GoogleIdentity,
        context: SignInContext,
    ) -> anyhow::Result<GoogleAccount> {
        let _ = context;
        self.find_or_create(db, identity).await
    }

    /// Where to send the visitor when the sign-in finishes, or `None` for
    /// [`GoogleConfig`]'s signed-in or new-account path. `return_to` is what the
    /// button was given, which the client controls: allow only paths of your
    /// own app, or this is an open redirect.
    fn destination(&self, _is_new: bool, _return_to: Option<&str>) -> Option<String> {
        None
    }
}

/// The longest `return_to` the server will read.
const MAX_RETURN_TO: usize = 512;

/// The callback's query string: where the visitor was headed.
#[derive(serde::Deserialize)]
struct ReturnTo {
    return_to: Option<String>,
}

/// Where the callback sends the visitor, and which client it trusts.
#[derive(Clone, Debug)]
pub struct GoogleConfig {
    client_id: Option<String>,
    ios_client_id: Option<String>,
    desktop_client_id: Option<String>,
    signed_in_path: String,
    new_account_path: String,
    require_nonce: bool,
}

impl GoogleConfig {
    /// `signed_in_path` is where a returning visitor lands (build it from
    /// the app's route, `Route::Home {}.to_string()`), `new_account_path`
    /// where a new account goes to finish its profile. The client id comes
    /// from `GOOGLE_OAUTH_CLIENT_ID`; see [`client_id`](Self::client_id).
    pub fn new(signed_in_path: impl Into<String>, new_account_path: impl Into<String>) -> Self {
        Self {
            client_id: None,
            ios_client_id: None,
            desktop_client_id: None,
            signed_in_path: signed_in_path.into(),
            new_account_path: new_account_path.into(),
            require_nonce: false,
        }
    }

    /// Refuse an ID token that carries no nonce. Off by default: app builds
    /// and pages from before nonces send none. A token
    /// that does carry one must always match a live, unused nonce, whatever
    /// this says. See the [module](super) docs.
    #[must_use]
    pub fn require_nonce(mut self, required: bool) -> Self {
        self.require_nonce = required;
        self
    }

    /// Trust this web client id instead of reading `GOOGLE_OAUTH_CLIENT_ID`.
    #[must_use]
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Also trust ID tokens issued to this **iOS** OAuth client, instead of
    /// reading `GOOGLE_IOS_CLIENT_ID`. The iOS app signs in with its own
    /// client (Google allows an iOS client only its reversed id as a
    /// redirect), so its tokens name that client as their audience, not the
    /// web one. Both must be in the same Google Cloud project for an account
    /// to have the same `sub` in each.
    #[must_use]
    pub fn ios_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.ios_client_id = Some(client_id.into());
        self
    }

    /// Also trust ID tokens issued to this **desktop** OAuth client, instead
    /// of reading `GOOGLE_DESKTOP_CLIENT_ID`. A desktop app built on Dioxus
    /// Native signs in in the system browser with a loopback redirect, which
    /// only a desktop client allows, so its tokens name that client. Same
    /// Google Cloud project as the web client, as for iOS.
    #[must_use]
    pub fn desktop_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.desktop_client_id = Some(client_id.into());
        self
    }

    fn resolved_client_id(&self) -> Option<String> {
        self.client_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .or_else(|| std::env::var("GOOGLE_OAUTH_CLIENT_ID").ok())
            .or_else(|| super::client_id().map(str::to_owned))
            .filter(|id| !id.trim().is_empty())
    }

    fn resolved_ios_client_id(&self) -> Option<String> {
        self.ios_client_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .or_else(|| std::env::var("GOOGLE_IOS_CLIENT_ID").ok())
            .or_else(|| super::ios_client_id().map(str::to_owned))
            .filter(|id| !id.trim().is_empty())
    }

    fn resolved_desktop_client_id(&self) -> Option<String> {
        self.desktop_client_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .or_else(|| std::env::var("GOOGLE_DESKTOP_CLIENT_ID").ok())
            .or_else(|| super::desktop_client_id().map(str::to_owned))
            .filter(|id| !id.trim().is_empty())
    }

    /// Every audience a token may name: the web client (which is required,
    /// and is the one Android tokens carry), and the iOS and desktop clients
    /// when there are.
    fn audiences(&self) -> Option<Vec<String>> {
        let mut audiences = vec![self.resolved_client_id()?.trim().to_owned()];
        for other in [
            self.resolved_ios_client_id(),
            self.resolved_desktop_client_id(),
        ]
        .into_iter()
        .flatten()
        {
            let other = other.trim().to_owned();
            if !audiences.contains(&other) {
                audiences.push(other);
            }
        }
        Some(audiences)
    }
}

struct Inner<C: Connection> {
    config: GoogleConfig,
    accounts: Box<dyn GoogleAccounts<C>>,
    verifier: Verifier,
}

/// How long one verifier, and the Google certificates it caches, is kept.
/// Google's own `max-age` usually expires them sooner; this bounds it.
const VERIFIER_TTL: Duration = Duration::from_secs(60 * 60);

/// The ID-token verifier, kept across requests: it caches Google's signing
/// certificates, and a new one per request would fetch them every time.
#[derive(Default)]
struct Verifier {
    cached: Mutex<Option<CachedVerifier>>,
}

struct CachedVerifier {
    client_ids: Vec<String>,
    created_at: Instant,
    client: google_oauth::AsyncClient,
}

impl Verifier {
    /// The verifier for `client_ids`, made again when the ids change or the
    /// cached one is older than [`VERIFIER_TTL`].
    fn client(&self, client_ids: &[String]) -> google_oauth::AsyncClient {
        let now = Instant::now();
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(verifier) = cached.as_ref()
            && reusable(&verifier.client_ids, verifier.created_at, client_ids, now)
        {
            return verifier.client.clone();
        }
        let client = google_oauth::AsyncClient::new_with_vec(client_ids);
        *cached = Some(CachedVerifier {
            client_ids: client_ids.to_vec(),
            created_at: now,
            client: client.clone(),
        });
        client
    }
}

fn reusable(cached: &[String], created_at: Instant, client_ids: &[String], now: Instant) -> bool {
    cached == client_ids && now.saturating_duration_since(created_at) < VERIFIER_TTL
}

/// The route Google posts to. Merge it **before** the session, auth and guard
/// layers, which only wrap the routes registered ahead of them:
///
/// ```ignore
/// dioxus::server::router(App)
///     .merge(google_router::<AppUser, Client, _>(config, MyAccounts))
///     .layer(Extension(db))
///     .layer(from_fn_with_state(guard, require_session::<AppUser, Client>))
///     .layer(AuthSessionLayer::<AppUser, Client>::new(Some(db)))
///     .layer(SessionLayer::new(store))
/// ```
///
/// A browser is redirected to the signed-in (or new-account) path; a request
/// sending `Accept: application/json`, which is how the Android flow calls it,
/// gets a [`GoogleSignedIn`] instead.
///
/// The web button also posts to [`GOOGLE_PREPARE_PATH`] when it renders, so the
/// callback knows who was signed in (see [`SignInContext`]). Load
/// [`SIGN_IN_LINK_SCHEMA`](crate::SIGN_IN_LINK_SCHEMA) for it.
pub fn google_router<U, C, A>(config: GoogleConfig, accounts: A) -> Router
where
    U: AuthUser,
    C: Connection,
    A: GoogleAccounts<C>,
{
    let inner = Arc::new(Inner::<C> {
        config,
        accounts: Box::new(accounts),
        verifier: Verifier::default(),
    });
    // Google posts `g_csrf_token` as a cookie and a form field, and the
    // receiver has to compare them; without it a page could sign a visitor in
    // as someone else with a token of its own.
    let prepare = Router::new().route(GOOGLE_PREPARE_PATH, post(prepare::<U, C>));
    let callback = crate::csrf::protect(
        Router::new().route(GOOGLE_CALLBACK_PATH, post(callback::<U, C>)),
        crate::csrf::DoubleSubmit::GOOGLE,
    );
    prepare.merge(callback).with_state(inner)
}

/// Records who is signed in, for the callback, in a cookie only it is sent. A
/// signed-out visitor's cookie is cleared instead, so a link left by whoever
/// used the browser before cannot carry over to the next sign-in. Answers
/// with the nonce the ID token is to carry ([`GooglePrepared`]).
async fn prepare<U, C>(context: SessionContext<U, C>) -> Response
where
    U: AuthUser,
    C: Connection,
{
    match sign_in::remember(&context.db, &context.session_user, None).await {
        Ok(token) => {
            let cookie = match token {
                Some(token) => link_cookie(&token, LINK_MAX_AGE),
                None => link_cookie("", 0),
            };
            let nonce = issue_nonce(&context.db).await.unwrap_or_else(|error| {
                // Best effort, so an app that has not loaded GOOGLE_SCHEMA
                // into a strict database still signs in. Said once.
                static SAID: std::sync::Once = std::sync::Once::new();
                SAID.call_once(|| {
                    eprintln!(
                        "g3-auth: Google sign-in runs without a nonce; load GOOGLE_SCHEMA ({error})"
                    );
                });
                None
            });
            (
                StatusCode::OK,
                [(header::SET_COOKIE, cookie)],
                Json(GooglePrepared { nonce }),
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::SET_COOKIE, link_cookie("", 0))],
            "Could not prepare Google sign-in.",
        )
            .into_response(),
    }
}

/// Issues a nonce, sweeping the ones that expired.
async fn issue_nonce<C: Connection>(db: &Surreal<C>) -> surrealdb::Result<Option<String>> {
    db.query(
        "DELETE google_nonce WHERE expires_at < time::now(); \
         CREATE google_nonce SET nonce = rand::string(40), expires_at = time::now() + 1h \
         RETURN VALUE nonce;",
    )
    .await?
    .take::<Option<String>>(1)
}

#[derive(serde::Deserialize, SurrealValue)]
struct IssuedNonce {
    nonce: String,
}

/// Uses up `nonce`. Single use: a replayed or expired one finds nothing.
async fn consume_nonce<C: Connection>(db: &Surreal<C>, nonce: &str) -> surrealdb::Result<bool> {
    Ok(!db
        .query(
            "DELETE google_nonce WHERE nonce = $nonce AND expires_at > time::now() RETURN BEFORE",
        )
        .bind(("nonce", nonce.to_owned()))
        .await?
        .take::<Vec<IssuedNonce>>(0)?
        .is_empty())
}

/// The nonce a verified token carries, if it has to be checked; an error when
/// it has none and one is required.
fn nonce_to_check(nonce: Option<&str>, required: bool) -> Result<Option<&str>, String> {
    match nonce.filter(|nonce| !nonce.is_empty()) {
        Some(nonce) => Ok(Some(nonce)),
        None if required => Err("The Google ID token carries no nonce.".into()),
        None => Ok(None),
    }
}

async fn callback<U, C>(
    State(inner): State<Arc<Inner<C>>>,
    context: SessionContext<U, C>,
    headers: HeaderMap,
    Query(query): Query<ReturnTo>,
    Form(params): Form<GoogleCallback>,
) -> Response
where
    U: AuthUser,
    C: Connection,
{
    let return_to = query.return_to.filter(|value| value.len() <= MAX_RETURN_TO);
    let link = crate::csrf::request_cookie(&headers, LINK_COOKIE)
        .filter(|token| !token.is_empty())
        .map(str::to_owned);
    let signed_in = match sign_in(
        &inner,
        &context,
        params.credential,
        link.as_deref(),
        return_to.as_deref(),
    )
    .await
    {
        Ok(signed_in) => signed_in,
        Err(message) => {
            // The reason can be a database error or the app's own; keep it in
            // the log, not the page.
            eprintln!("Sign in with Google failed: {message}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign in with Google could not be completed.",
            )
                .into_response();
        }
    };

    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json"));
    let mut response = if wants_json {
        Json(signed_in).into_response()
    } else {
        Redirect::to(&signed_in.destination).into_response()
    };
    if link.is_some()
        && let Ok(cleared) = link_cookie("", 0).parse()
    {
        response.headers_mut().insert(header::SET_COOKIE, cleared);
    }
    response
}

async fn sign_in<U, C>(
    inner: &Inner<C>,
    context: &SessionContext<U, C>,
    credential: String,
    link: Option<&str>,
    return_to: Option<&str>,
) -> Result<GoogleSignedIn, String>
where
    U: AuthUser,
    C: Connection,
{
    let audiences = inner
        .config
        .audiences()
        .ok_or("GOOGLE_OAUTH_CLIENT_ID is not configured.")?;
    // Checks the signature, issuer, audience and expiry. The audience is the
    // web client for the web button and Android, the iOS client for iOS.
    let payload = inner
        .verifier
        .client(&audiences)
        .validate_id_token(credential)
        .await
        .map_err(|error| error.to_string())?;

    // A nonce the token carries must be one this server issued and nobody
    // has used: that is what stops a captured token being posted again.
    if let Some(nonce) = nonce_to_check(payload.nonce.as_deref(), inner.config.require_nonce)?
        && !consume_nonce(&context.db, nonce)
            .await
            .map_err(|error| error.to_string())?
    {
        return Err("The Google sign-in's nonce expired or was already used.".into());
    }

    // Only once the token checks out, so a forged post cannot use up a link.
    let recalled = match link {
        Some(token) => sign_in::recall(&context.db, token)
            .await
            .map_err(|error| error.to_string())?,
        None => None,
    };
    let account = inner
        .accounts
        .find_link_or_create(
            &context.db,
            GoogleIdentity {
                subject: payload.sub,
                email: payload.email,
                email_verified: payload.email_verified.unwrap_or(false),
                name: payload.name,
                picture: payload.picture,
            },
            SignInContext::resolve(&context.session_user, recalled),
        )
        .await
        .map_err(|error| error.to_string())?;

    // A new session id: a native callback arrives with the session it had.
    sign_in::start_session(&context.auth_session, account.user_id);

    let destination = inner
        .accounts
        .destination(account.is_new, return_to)
        .unwrap_or_else(|| {
            if account.is_new {
                inner.config.new_account_path.clone()
            } else {
                inner.config.signed_in_path.clone()
            }
        });
    Ok(GoogleSignedIn {
        destination,
        is_new: account.is_new,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_callback_is_public_because_it_is_how_a_visitor_signs_in() {
        assert!(crate::is_public_endpoint(GOOGLE_CALLBACK_PATH));
        assert!(crate::is_public_endpoint(GOOGLE_PREPARE_PATH));
        assert!(!crate::is_public_endpoint(
            "/api/v1/google_signin_callback/extra"
        ));
    }

    #[test]
    fn the_link_cookie_crosses_the_post_but_reaches_only_the_callback() {
        let cookie = link_cookie("abc", LINK_MAX_AGE);
        assert!(cookie.starts_with("g3_google_link=abc;"));
        for part in [
            "HttpOnly",
            "Secure",
            "SameSite=None",
            "Path=/api/v1/google_signin_callback",
        ] {
            assert!(cookie.contains(part), "{cookie} lacks {part}");
        }
        assert!(link_cookie("", 0).contains("Max-Age=0"));
    }

    use surrealdb::engine::local::{Db, Mem};

    async fn database() -> Surreal<Db> {
        let db = Surreal::new::<Mem>(()).await.expect("in-memory database");
        db.use_ns("test").use_db("test").await.expect("namespace");
        db.query(crate::GOOGLE_SCHEMA)
            .await
            .expect("schema")
            .check()
            .expect("schema applies");
        db
    }

    #[tokio::test]
    async fn a_nonce_is_single_use() {
        let db = database().await;
        let nonce = issue_nonce(&db).await.unwrap().expect("issued");
        assert_eq!(nonce.len(), 40);
        assert_ne!(
            issue_nonce(&db).await.unwrap().as_deref(),
            Some(nonce.as_str())
        );
        assert!(consume_nonce(&db, &nonce).await.unwrap(), "first use");
        assert!(
            !consume_nonce(&db, &nonce).await.unwrap(),
            "a replay finds nothing"
        );
        assert!(!consume_nonce(&db, "never-issued").await.unwrap());
    }

    #[tokio::test]
    async fn an_expired_nonce_is_refused_and_swept() {
        let db = database().await;
        let nonce = issue_nonce(&db).await.unwrap().unwrap();
        db.query("UPDATE google_nonce SET expires_at = time::now() - 1s")
            .await
            .unwrap()
            .check()
            .unwrap();
        assert!(!consume_nonce(&db, &nonce).await.unwrap());
        issue_nonce(&db).await.unwrap().unwrap();
        let left: Vec<String> = db
            .query("SELECT VALUE nonce FROM google_nonce")
            .await
            .unwrap()
            .take(0)
            .unwrap();
        assert_eq!(left.len(), 1, "issuing swept the expired nonce");
    }

    #[test]
    fn a_token_without_a_nonce_passes_only_when_none_is_required() {
        assert_eq!(nonce_to_check(Some("n"), false), Ok(Some("n")));
        assert_eq!(nonce_to_check(Some("n"), true), Ok(Some("n")));
        assert_eq!(nonce_to_check(None, false), Ok(None));
        assert_eq!(nonce_to_check(Some(""), false), Ok(None));
        assert!(nonce_to_check(None, true).is_err());
        assert!(nonce_to_check(Some(""), true).is_err());
        assert!(!GoogleConfig::new("/", "/").require_nonce);
        assert!(
            GoogleConfig::new("/", "/")
                .require_nonce(true)
                .require_nonce
        );
    }

    #[test]
    fn the_verifier_is_shared_until_the_client_id_changes_or_it_ages_out() {
        let start = Instant::now();
        let web = vec!["web".to_owned()];
        let both = vec!["web".to_owned(), "ios".to_owned()];
        assert!(reusable(&web, start, &web, start));
        assert!(reusable(
            &web,
            start,
            &web,
            start + VERIFIER_TTL - Duration::from_secs(1)
        ));
        assert!(!reusable(&web, start, &web, start + VERIFIER_TTL));
        assert!(!reusable(&web, start, &["other".to_owned()], start));
        assert!(!reusable(&web, start, &both, start), "an iOS client added");
    }

    #[test]
    fn an_explicit_client_id_wins_and_a_blank_one_is_unset() {
        let config = GoogleConfig::new("/home", "/welcome").client_id("web-client");
        assert_eq!(config.resolved_client_id().as_deref(), Some("web-client"));
        let blank = GoogleConfig::new("/home", "/welcome").client_id("  ");
        // Falls through to the environment, which this test does not set.
        if std::env::var("GOOGLE_OAUTH_CLIENT_ID").is_err() && super::super::client_id().is_none() {
            assert_eq!(blank.resolved_client_id(), None);
        }
    }

    #[test]
    fn ios_tokens_are_accepted_beside_web_ones() {
        let config = GoogleConfig::new("/home", "/welcome")
            .client_id("web.apps.googleusercontent.com")
            .ios_client_id(" ios.apps.googleusercontent.com ");
        assert_eq!(
            config.audiences().unwrap(),
            [
                "web.apps.googleusercontent.com",
                "ios.apps.googleusercontent.com"
            ]
        );
        // The same id twice is one audience.
        let same = GoogleConfig::new("/", "/")
            .client_id("web")
            .ios_client_id("web");
        assert_eq!(same.audiences().unwrap(), ["web"]);
        // A desktop client is trusted beside them.
        let desktop = GoogleConfig::new("/", "/")
            .client_id("web")
            .ios_client_id("ios")
            .desktop_client_id("desktop");
        assert_eq!(desktop.audiences().unwrap(), ["web", "ios", "desktop"]);
        // The web client stays required: it is what the web button and
        // Android sign in with.
        if std::env::var("GOOGLE_OAUTH_CLIENT_ID").is_err() && super::super::client_id().is_none() {
            assert_eq!(
                GoogleConfig::new("/", "/").ios_client_id("ios").audiences(),
                None
            );
        }
    }
}
