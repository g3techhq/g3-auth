use std::sync::Arc;

use async_trait::async_trait;
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use surrealdb::{Connection, Surreal};
use surrealdb_types::SurrealValue;

use super::{
    APPLE_CALLBACK_PATH, APPLE_HANDOFF_PARAM, APPLE_HANDOFF_PATH, APPLE_PREPARE_PATH,
    APPLE_START_PATH, AppleChallenge, AppleHandoff, AppleHandoffRedeem, ApplePrepare,
    AppleSignedIn, tokens,
};
use crate::{AuthUser, PublicEndpoint, SessionContext, SignInContext, sign_in};

// Both run before there is a session, so the guard has to let them through.
// Registered here, beside the routes, so mounting the router and opening the
// paths are one decision.
inventory::submit!(PublicEndpoint::new(APPLE_PREPARE_PATH));
inventory::submit!(PublicEndpoint::new(APPLE_CALLBACK_PATH));
// The Android flow's: the browser starting at Apple, and the app collecting
// the session afterwards. Neither has a session yet.
inventory::submit!(PublicEndpoint::new(APPLE_START_PATH));
inventory::submit!(PublicEndpoint::new(APPLE_HANDOFF_PATH));

/// Who Apple says the visitor is. Only `subject` is guaranteed.
#[derive(Clone, Debug)]
pub struct AppleIdentity {
    /// Apple's stable account id (`sub`). Key accounts on this, never on the
    /// email, which can be a private relay address.
    pub subject: String,
    /// The email in the signed identity token, if any. Apple shares it with
    /// the first authorization, and the token repeats it.
    pub email: Option<String>,
    /// Whether Apple has verified [`email`](Self::email).
    pub email_verified: bool,
    /// The name, only on the first authorization and only if the visitor
    /// shared it. It is not signed, so use it for display and nothing else.
    pub name: Option<String>,
    /// The Apple client the token was issued to (the Services ID or the bundle
    /// id). [`revoke_token`] needs it back.
    pub client_id: String,
    /// The refresh token, when a signing key is configured. Keep it with the
    /// account and hand it to [`revoke_token`] when the account is deleted.
    /// `None` when the key was missing at this sign-in: that account cannot be
    /// revoked until it signs in with Apple again once the key is configured
    /// (see the [module](super) docs).
    pub refresh_token: Option<String>,
}

/// The account an Apple identity maps to.
#[derive(Clone, Debug)]
pub struct AppleAccount {
    /// The account record's key (`k3j2h1` for `user:k3j2h1`).
    pub user_id: String,
    /// Whether this sign-in created the account.
    pub is_new: bool,
}

/// Finds or creates the app's account for a verified Apple identity.
#[async_trait]
pub trait AppleAccounts<C: Connection>: Send + Sync + 'static {
    /// The account for `identity`, created if there is none yet. Look it up by
    /// [`AppleIdentity::subject`], and bind values rather than formatting them
    /// into the query. Store the refresh token if you want to revoke it later.
    async fn find_or_create(
        &self,
        db: &Surreal<C>,
        identity: AppleIdentity,
    ) -> anyhow::Result<AppleAccount>;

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
        identity: AppleIdentity,
        context: SignInContext,
    ) -> anyhow::Result<AppleAccount> {
        let _ = context;
        self.find_or_create(db, identity).await
    }

    /// Where to send the visitor when the attempt finishes, or `None` for
    /// [`AppleConfig`]'s signed-in or new-account path. `return_to` is what the
    /// button was given, which the client controls: allow only paths of your
    /// own app, or this is an open redirect.
    fn destination(&self, _is_new: bool, _return_to: Option<&str>) -> Option<String> {
        None
    }
}

/// Where the callback sends the visitor, and which Apple clients it trusts.
#[derive(Clone, Debug)]
pub struct AppleConfig {
    signed_in_path: String,
    new_account_path: String,
    services_id: Option<String>,
    native_client_id: Option<String>,
    origin: Option<String>,
    return_url: Option<String>,
}

impl AppleConfig {
    /// `signed_in_path` is where a returning visitor lands, `new_account_path`
    /// where a new account goes to finish its profile. Everything else comes
    /// from the environment; see the [module](super) docs.
    pub fn new(signed_in_path: impl Into<String>, new_account_path: impl Into<String>) -> Self {
        Self {
            signed_in_path: signed_in_path.into(),
            new_account_path: new_account_path.into(),
            services_id: None,
            native_client_id: None,
            origin: None,
            return_url: None,
        }
    }

    /// Use this Services ID instead of `APPLE_SERVICES_ID`.
    #[must_use]
    pub fn services_id(mut self, services_id: impl Into<String>) -> Self {
        self.services_id = Some(services_id.into());
        self
    }

    /// The iOS app's bundle id, the audience of native tokens, instead of
    /// `APPLE_BUNDLE_ID`.
    #[must_use]
    pub fn native_client_id(mut self, bundle_id: impl Into<String>) -> Self {
        self.native_client_id = Some(bundle_id.into());
        self
    }

    /// The public origin Apple returns to, instead of `APP_ORIGIN`.
    #[must_use]
    pub fn origin(mut self, origin: impl Into<String>) -> Self {
        self.origin = Some(origin.into());
        self
    }

    /// The App Link the Android flow returns to, instead of `<origin>/open`.
    /// The app must claim it (and Android verify the claim); give it without
    /// a query.
    #[must_use]
    pub fn return_url(mut self, url: impl Into<String>) -> Self {
        self.return_url = Some(url.into());
        self
    }

    fn resolved_services_id(&self) -> Option<String> {
        self.services_id
            .clone()
            .or_else(|| tokens::env("APPLE_SERVICES_ID"))
    }

    fn resolved_native_client_id(&self) -> Option<String> {
        self.native_client_id
            .clone()
            .or_else(|| tokens::env("APPLE_BUNDLE_ID"))
    }

    fn resolved_origin(&self) -> Option<String> {
        self.origin
            .clone()
            .filter(|origin| !origin.trim().is_empty())
            .or_else(|| tokens::env("APP_ORIGIN"))
    }

    /// Where Apple returns a web sign-in. A debug build without an origin uses
    /// `http://localhost:8080`; a release build has none, and
    /// [`apple_router`] refuses to start that way.
    fn redirect_uri(&self) -> Option<String> {
        Some(format!("{}{APPLE_CALLBACK_PATH}", self.public_origin()?))
    }

    /// The public origin without a trailing slash, with the debug fallback.
    fn public_origin(&self) -> Option<String> {
        let origin = self
            .resolved_origin()
            .or_else(|| cfg!(debug_assertions).then(|| "http://localhost:8080".into()))?;
        Some(origin.trim_end_matches('/').to_owned())
    }

    /// Where the Android flow's browser starts for `state`.
    fn start_url(&self, state: &str) -> Option<String> {
        Some(format!(
            "{}{APPLE_START_PATH}?state={state}",
            self.public_origin()?
        ))
    }

    /// The App Link the Android flow returns to.
    fn android_return_url(&self) -> Option<String> {
        self.return_url
            .clone()
            .filter(|url| !url.trim().is_empty())
            .map(|url| url.trim().to_owned())
            .or_else(|| Some(format!("{}/open", self.public_origin()?)))
    }
}

/// Why the web flow cannot start with this origin, or `None`. Only matters
/// when the web flow is on (a Services ID is configured): the native flow has
/// no return URL. A missing origin is only a problem in a release build,
/// where the debug fallback to `localhost` would send real visitors nowhere.
fn origin_problem(web_flow: bool, origin: Option<&str>, release: bool) -> Option<String> {
    if !web_flow {
        return None;
    }
    match origin {
        None if release => Some(
            "APPLE_SERVICES_ID is set but APP_ORIGIN is not (nor AppleConfig::origin), so Apple \
             would return web sign-ins to http://localhost:8080. Set APP_ORIGIN to the app's \
             public origin, such as https://example.com."
                .into(),
        ),
        None => None,
        Some(origin) => match url::Url::parse(origin) {
            Ok(url) if matches!(url.scheme(), "http" | "https") && url.has_host() => None,
            _ => Some(
                "APP_ORIGIN (or AppleConfig::origin) is not an http(s) origin such as \
                 https://example.com."
                    .into(),
            ),
        },
    }
}

/// Checks the configuration once, as the router is built: a release build
/// with a web flow and no origin stops here, and a missing or unreadable
/// signing key is logged (names only, never a value).
fn check_at_startup(config: &AppleConfig) {
    let release = !cfg!(debug_assertions);
    let web_flow = config.resolved_services_id().is_some();
    if let Some(problem) = origin_problem(web_flow, config.resolved_origin().as_deref(), release) {
        assert!(!release, "g3-auth: {problem}");
        eprintln!("g3-auth: {problem}");
    }
    if (web_flow || config.resolved_native_client_id().is_some())
        && let Some(warning) =
            tokens::key_warning(tokens::KeyPresence::from_env(), tokens::check_private_key())
    {
        eprintln!("{warning}");
    }
}

struct Inner<C: Connection> {
    config: AppleConfig,
    accounts: Box<dyn AppleAccounts<C>>,
}

/// The routes behind the button. Merge it **before** the session, auth and
/// guard layers, which only wrap the routes registered ahead of them:
///
/// ```ignore
/// dioxus::server::router(App)
///     .merge(apple_router::<AppUser, Client, _>(config, MyAccounts))
///     .layer(Extension(db))
///     .layer(from_fn_with_state(guard, require_session::<AppUser, Client>))
///     .layer(AuthSessionLayer::<AppUser, Client>::new(Some(db)))
///     .layer(SessionLayer::new(store))
/// ```
///
/// A browser is redirected to the signed-in (or new-account) path; a request
/// sending `Accept: application/json`, which is how the iOS flow calls it, gets
/// an [`AppleSignedIn`] instead. A browser post must carry the `apple_state`
/// cookie the button set; see [`csrf`](crate::csrf).
///
/// # Startup checks
///
/// Build it after the environment is loaded. It logs a warning when Sign in
/// with Apple is configured without a complete, readable signing key, since
/// accounts that sign in then get no refresh token to revoke on deletion.
///
/// # Panics
///
/// In a release build, when a Services ID is configured (the web flow is on)
/// but neither `APP_ORIGIN` nor [`AppleConfig::origin`] names the public
/// origin, or the origin is not an `http(s)` URL: Apple would otherwise be
/// told to return visitors to `localhost`.
pub fn apple_router<U, C, A>(config: AppleConfig, accounts: A) -> Router
where
    U: AuthUser,
    C: Connection,
    A: AppleAccounts<C>,
{
    check_at_startup(&config);
    let inner = Arc::new(Inner::<C> {
        config,
        accounts: Box::new(accounts),
    });

    let prepare = Router::new()
        .route(APPLE_PREPARE_PATH, post(prepare::<U, C>))
        .route(APPLE_START_PATH, get(start::<U, C>))
        .route(APPLE_HANDOFF_PATH, post(redeem::<U, C>));
    let callback = crate::csrf::protect(
        Router::new().route(APPLE_CALLBACK_PATH, post(callback::<U, C>)),
        crate::csrf::DoubleSubmit::APPLE,
    );
    prepare.merge(callback).with_state(inner)
}

/// Revokes an Apple refresh token, for when the account that holds it is
/// deleted. App Store review (guideline 5.1.1(v)) expects a deleted account to
/// stop being linked to Apple. Needs the signing key.
pub async fn revoke_token(client_id: &str, refresh_token: &str) -> anyhow::Result<()> {
    tokens::revoke(client_id, refresh_token).await
}

#[derive(Deserialize, SurrealValue)]
struct Challenge {
    nonce: String,
    native: bool,
    redirect_uri: Option<String>,
    return_to: Option<String>,
    handoff_secret: Option<String>,
    /// A desktop app's loopback return URL; `None` for the App Link.
    #[serde(default)]
    return_url: Option<String>,
}

/// A desktop app's listener, which the handoff returns to. `127.0.0.1` by
/// number: `localhost` can resolve elsewhere.
fn loopback_return_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/")
}

/// Whether a return link goes to a desktop app's listener, which the browser
/// is redirected to rather than shown a button for.
fn is_loopback(link: &str) -> bool {
    link.starts_with("http://127.0.0.1:")
}

async fn prepare<U, C>(
    State(inner): State<Arc<Inner<C>>>,
    context: SessionContext<U, C>,
    body: Option<Json<ApplePrepare>>,
) -> Response
where
    U: AuthUser,
    C: Connection,
{
    let ApplePrepare {
        native,
        return_to,
        handoff,
        loopback_port,
    } = body.map(|Json(body)| body).unwrap_or_default();
    if loopback_port.is_some() && !handoff {
        return (
            StatusCode::BAD_REQUEST,
            "A loopback port is only for a handed-off sign-in.",
        )
            .into_response();
    }
    if native && handoff {
        return (
            StatusCode::BAD_REQUEST,
            "A sign-in is either native or handed off, not both.",
        )
            .into_response();
    }
    // Opaque to us, but bounded: it is stored and handed back to the app.
    let return_to = return_to.filter(|value| value.len() <= MAX_RETURN_TO);
    let Some(services_id) = inner.config.resolved_services_id() else {
        return (
            StatusCode::NOT_FOUND,
            "Sign in with Apple is not configured.",
        )
            .into_response();
    };
    let redirect_uri = if native {
        None
    } else {
        let Some(redirect_uri) = inner.config.redirect_uri() else {
            return (
                StatusCode::NOT_FOUND,
                "Sign in with Apple is not configured.",
            )
                .into_response();
        };
        Some(redirect_uri)
    };
    let loopback = loopback_port.map(loopback_return_url);
    let return_url = if handoff {
        let Some(return_url) = loopback
            .clone()
            .or_else(|| inner.config.android_return_url())
        else {
            return (
                StatusCode::NOT_FOUND,
                "Sign in with Apple is not configured.",
            )
                .into_response();
        };
        Some(return_url)
    } else {
        None
    };
    let started = async {
        let issued = issue(
            &context.db,
            native,
            handoff,
            redirect_uri.clone(),
            return_to,
            loopback,
        )
        .await?;
        // This request is same-site and carries the session; Apple's post
        // back will not. The `state` it returns with names who started it.
        if let Some(issued) = &issued {
            sign_in::remember(
                &context.db,
                &context.session_user,
                Some(issued.state.clone()),
            )
            .await?;
        }
        surrealdb::Result::Ok(issued)
    };
    match started.await {
        Ok(Some(issued)) => {
            let handoff = match (return_url, issued.handoff_secret) {
                (Some(return_url), Some(secret)) => Some(AppleHandoff {
                    start_url: inner.config.start_url(&issued.state).unwrap_or_default(),
                    return_url,
                    secret,
                }),
                _ => None,
            };
            Json(AppleChallenge {
                services_id,
                redirect_uri: redirect_uri.unwrap_or_default(),
                state: issued.state,
                nonce: issued.nonce,
                handoff,
            })
            .into_response()
        }
        Ok(None) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not start Sign in with Apple.",
        )
            .into_response(),
    }
}

/// The longest `return_to` the server will keep.
const MAX_RETURN_TO: usize = 512;

/// Starts an attempt, sweeping the ones that expired.
async fn issue<C: Connection>(
    db: &Surreal<C>,
    native: bool,
    handoff: bool,
    redirect_uri: Option<String>,
    return_to: Option<String>,
    return_url: Option<String>,
) -> surrealdb::Result<Option<Issued>> {
    db.query(
        "DELETE apple_challenge WHERE expires_at < time::now(); \
         CREATE apple_challenge SET state = rand::string(40), nonce = rand::string(40), \
         native = $native, redirect_uri = $redirect_uri, return_to = $return_to, \
         handoff_secret = IF $handoff THEN rand::string(40) ELSE NONE END, \
         return_url = $return_url, expires_at = time::now() + 10m \
         RETURN state, nonce, handoff_secret;",
    )
    .bind(("native", native))
    .bind(("handoff", handoff))
    .bind(("redirect_uri", redirect_uri))
    .bind(("return_to", return_to))
    .bind(("return_url", return_url))
    .await?
    .take::<Option<Issued>>(1)
}

/// Ends an attempt. Single use: a replayed or expired `state` finds nothing.
async fn consume<C: Connection>(
    db: &Surreal<C>,
    state: &str,
) -> surrealdb::Result<Option<Challenge>> {
    Ok(db
        .query("DELETE apple_challenge WHERE state = $state AND expires_at > time::now() RETURN BEFORE")
        .bind(("state", state.to_owned()))
        .await?
        .take::<Vec<Challenge>>(0)?
        .into_iter()
        .next())
}

#[derive(Deserialize, SurrealValue)]
struct Issued {
    state: String,
    nonce: String,
    handoff_secret: Option<String>,
}

/// What the Android flow's browser needs from a live handoff challenge.
#[derive(Deserialize, SurrealValue)]
struct Started {
    nonce: String,
    redirect_uri: Option<String>,
}

/// A live handoff challenge's nonce and return URL, without using it up: the
/// callback does that. `None` for any other challenge, so the start path
/// cannot set the cookie for a web sign-in.
async fn started<C: Connection>(
    db: &Surreal<C>,
    state: &str,
) -> surrealdb::Result<Option<Started>> {
    Ok(db
        .query(
            "SELECT nonce, redirect_uri FROM apple_challenge \
             WHERE state = $state AND handoff_secret != NONE AND expires_at > time::now() LIMIT 1",
        )
        .bind(("state", state.to_owned()))
        .await?
        .take::<Vec<Started>>(0)?
        .into_iter()
        .next())
}

/// Keeps a finished handoff sign-in for the app, sweeping expired ones.
/// Returns the one-time code.
async fn hand_off<C: Connection>(
    db: &Surreal<C>,
    secret: &str,
    user: &str,
    signed_in: &AppleSignedIn,
) -> surrealdb::Result<Option<String>> {
    db.query(
        "DELETE apple_handoff WHERE expires_at < time::now(); \
         CREATE apple_handoff SET code = rand::string(40), secret = $secret, user = $user, \
         is_new = $is_new, destination = $destination, expires_at = time::now() + 5m \
         RETURN VALUE code;",
    )
    .bind(("secret", secret.to_owned()))
    .bind(("user", user.to_owned()))
    .bind(("is_new", signed_in.is_new))
    .bind(("destination", signed_in.destination.clone()))
    .await?
    .take::<Option<String>>(1)
}

#[derive(Deserialize, SurrealValue)]
struct HandedOff {
    user: String,
    is_new: bool,
    destination: String,
}

/// Uses up a handoff. Single use, and only with its secret: a wrong secret
/// finds nothing and leaves it for the app.
async fn collect<C: Connection>(
    db: &Surreal<C>,
    code: &str,
    secret: &str,
) -> surrealdb::Result<Option<HandedOff>> {
    Ok(db
        .query(
            "DELETE apple_handoff WHERE code = $code AND secret = $secret \
             AND expires_at > time::now() RETURN BEFORE",
        )
        .bind(("code", code.to_owned()))
        .bind(("secret", secret.to_owned()))
        .await?
        .take::<Vec<HandedOff>>(0)?
        .into_iter()
        .next())
}

/// Apple's authorization URL for a web sign-in that posts back to
/// `redirect_uri`, as Apple's own script builds it.
fn authorize_url(services_id: &str, redirect_uri: &str, state: &str, nonce: &str) -> String {
    let query = [
        ("client_id", services_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code id_token"),
        ("scope", "name email"),
        ("response_mode", "form_post"),
        ("state", state),
        ("nonce", nonce),
    ]
    .into_iter()
    .map(|(key, value)| {
        // `%20`, not the form encoding's `+`, as Apple's script sends it.
        let value: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
        format!("{key}={}", value.replace('+', "%20"))
    })
    .collect::<Vec<_>>()
    .join("&");
    format!("https://appleid.apple.com/auth/authorize?{query}")
}

/// The `apple_state` cookie the callback's double submit reads, as the web
/// button sets it.
fn state_cookie(state: &str) -> String {
    format!("apple_state={state}; Max-Age=600; Path=/; HttpOnly; Secure; SameSite=None")
}

#[derive(Deserialize)]
struct StartQuery {
    state: String,
}

/// The Android flow's first page in the browser: the `apple_state` cookie the
/// callback checks, then Apple. Only for a live handoff challenge: for a web
/// one this would let any page give a visitor's browser the cookie for a
/// challenge it did not start, which is what the cookie is there to prevent.
async fn start<U, C>(
    State(inner): State<Arc<Inner<C>>>,
    context: SessionContext<U, C>,
    Query(query): Query<StartQuery>,
) -> Response
where
    U: AuthUser,
    C: Connection,
{
    let expired = || {
        (
            StatusCode::NOT_FOUND,
            [(header::CACHE_CONTROL, "no-store")],
            "This sign-in has expired. Return to the app and try again.",
        )
            .into_response()
    };
    let Some(services_id) = inner.config.resolved_services_id() else {
        return expired();
    };
    let Ok(Some(challenge)) = started(&context.db, &query.state).await else {
        return expired();
    };
    let Some(redirect_uri) = challenge.redirect_uri else {
        return expired();
    };
    let mut response = Redirect::to(&authorize_url(
        &services_id,
        &redirect_uri,
        &query.state,
        &challenge.nonce,
    ))
    .into_response();
    if let Ok(cookie) = state_cookie(&query.state).parse() {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// Escapes text for an HTML attribute or element.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The return link for a handoff code.
fn return_link(return_url: &str, code: &str) -> String {
    format!("{return_url}?{APPLE_HANDOFF_PARAM}={code}")
}

/// The page the browser shows once Apple's post checks out, for an app that
/// is not the browser. A button, not a redirect: a browser opens an App Link
/// in its app on a tap, but may load a redirect to one as a web page, where
/// the code would be lost.
fn handoff_page(link: &str) -> Response {
    let link = escape_html(link);
    let page = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Return to the app</title>
<style>
body {{ font: 17px/1.4 system-ui, sans-serif; margin: 0; min-height: 100vh; display: grid; place-items: center; }}
main {{ max-width: 22rem; padding: 2rem; text-align: center; }}
a {{ display: block; padding: 0.9rem 1rem; border-radius: 0.6rem; background: CanvasText; color: Canvas; text-decoration: none; font-weight: 600; }}
</style>
</head>
<body>
<main>
<h1>Signed in with Apple</h1>
<p>Return to the app to finish signing in.</p>
<a href="{link}">Return to the app</a>
</main>
</body>
</html>
"#
    );
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'",
            ),
        ],
        Html(page),
    )
        .into_response()
}

/// The Android app collects its sign-in: the code from the return link and
/// the secret from the challenge, both once. Refuses a browser (a request with
/// an `Origin`): an app's HTTP client sends none, and a page that could post
/// its own code and secret here would sign the visitor into its account.
async fn redeem<U, C>(
    context: SessionContext<U, C>,
    headers: HeaderMap,
    Form(form): Form<AppleHandoffRedeem>,
) -> Response
where
    U: AuthUser,
    C: Connection,
{
    if headers.contains_key(header::ORIGIN) {
        return (
            StatusCode::FORBIDDEN,
            "Sign in with Apple could not be completed.",
        )
            .into_response();
    }
    match collect(&context.db, &form.code, &form.secret).await {
        Ok(Some(handed_off)) => {
            sign_in::start_session(&context.auth_session, handed_off.user);
            Json(AppleSignedIn {
                destination: handed_off.destination,
                is_new: handed_off.is_new,
            })
            .into_response()
        }
        Ok(None) => (
            StatusCode::BAD_REQUEST,
            "The sign-in expired or was already used.",
        )
            .into_response(),
        Err(error) => {
            eprintln!("Sign in with Apple could not be handed off: {error}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign in with Apple could not be completed.",
            )
                .into_response()
        }
    }
}

/// Apple's web form fields, and the native plugin's envelope in `credential`.
#[derive(Deserialize)]
struct CallbackForm {
    code: Option<String>,
    id_token: Option<String>,
    state: Option<String>,
    user: Option<String>,
    credential: Option<String>,
}

/// What the iOS plugin returns.
#[derive(Deserialize)]
struct NativeCredential {
    identity_token: String,
    authorization_code: String,
    state: String,
    display_name: Option<String>,
}

/// Apple's first-authorization `user` field (web). Unsigned.
#[derive(Deserialize)]
struct UserField {
    name: Option<UserName>,
}

#[derive(Deserialize)]
struct UserName {
    #[serde(rename = "firstName")]
    first_name: Option<String>,
    #[serde(rename = "lastName")]
    last_name: Option<String>,
}

/// The fields of a callback, whichever way it arrived.
#[derive(Debug, PartialEq, Eq)]
struct Presented {
    code: Option<String>,
    id_token: Option<String>,
    state: String,
    name: Option<String>,
}

fn present(form: CallbackForm) -> Result<Presented, String> {
    if let Some(raw) = form.credential {
        let native: NativeCredential = serde_json::from_str(&raw)
            .map_err(|_| "The Apple credential is malformed.".to_string())?;
        return Ok(Presented {
            code: Some(native.authorization_code),
            id_token: Some(native.identity_token),
            state: native.state,
            name: native.display_name,
        });
    }
    let name = form
        .user
        .as_deref()
        .and_then(|raw| serde_json::from_str::<UserField>(raw).ok())
        .and_then(|user| user.name)
        .map(|name| {
            [name.first_name, name.last_name]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ")
        });
    Ok(Presented {
        code: form.code,
        id_token: form.id_token,
        state: form
            .state
            .ok_or_else(|| "The Apple callback has no state.".to_string())?,
        name,
    })
}

/// The nonce the identity token must carry: native tokens hold its SHA-256 hex.
fn expected_nonce(nonce: &str, native: bool) -> String {
    if native {
        hex::encode(Sha256::digest(nonce.as_bytes()))
    } else {
        nonce.to_string()
    }
}

/// A shared name is trimmed, collapsed and bounded; an empty one is no name.
fn clean_name(name: Option<String>) -> Option<String> {
    let name = name?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(80)
        .collect::<String>();
    (!name.is_empty()).then_some(name)
}

async fn callback<U, C>(
    State(inner): State<Arc<Inner<C>>>,
    context: SessionContext<U, C>,
    headers: HeaderMap,
    Form(form): Form<CallbackForm>,
) -> Response
where
    U: AuthUser,
    C: Connection,
{
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json"));
    match sign_in(&inner, &context, form).await {
        Ok(Outcome::Session(signed_in)) if wants_json => Json(signed_in).into_response(),
        Ok(Outcome::Session(signed_in)) => Redirect::to(&signed_in.destination).into_response(),
        // A desktop app's listener: nothing to tap, the browser goes there.
        Ok(Outcome::HandOff(link)) if is_loopback(&link) => (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            Redirect::to(&link),
        )
            .into_response(),
        Ok(Outcome::HandOff(link)) => handoff_page(&link),
        Err(message) => {
            // The reason can name a token; keep it in the log, not the page.
            eprintln!("Sign in with Apple failed: {message}");
            (
                StatusCode::BAD_REQUEST,
                "Sign in with Apple could not be completed.",
            )
                .into_response()
        }
    }
}

/// How a checked callback ends.
enum Outcome {
    /// This request's session is signed in.
    Session(AppleSignedIn),
    /// The app collects the session: the browser is shown this return link.
    HandOff(String),
}

async fn sign_in<U, C>(
    inner: &Inner<C>,
    context: &SessionContext<U, C>,
    form: CallbackForm,
) -> Result<Outcome, String>
where
    U: AuthUser,
    C: Connection,
{
    let presented = present(form)?;

    let challenge = consume(&context.db, &presented.state)
        .await
        .map_err(|error| error.to_string())?
        .ok_or("The sign-in attempt expired or was already used.")?;

    // The challenge, not the request, says which Apple client this is.
    let client_id = if challenge.native {
        inner
            .config
            .resolved_native_client_id()
            .ok_or("APPLE_BUNDLE_ID is not configured.")?
    } else {
        inner
            .config
            .resolved_services_id()
            .ok_or("APPLE_SERVICES_ID is not configured.")?
    };
    let nonce = expected_nonce(&challenge.nonce, challenge.native);

    let (claims, refresh_token) = if tokens::key_configured() && presented.code.is_some() {
        // Apple vouches for the code itself, so the token it returns is the one
        // that counts. A token posted beside it must be the same account's.
        let code = presented.code.as_deref().unwrap_or_default();
        let exchanged = tokens::exchange_code(&client_id, code, challenge.redirect_uri.as_deref())
            .await
            .map_err(|error| error.to_string())?;
        let claims = tokens::verify(&exchanged.id_token, &client_id, &nonce)
            .await
            .map_err(|error| error.to_string())?;
        if let Some(posted) = presented.id_token.as_deref() {
            let posted = tokens::verify(posted, &client_id, &nonce)
                .await
                .map_err(|error| error.to_string())?;
            if posted.sub != claims.sub {
                return Err("The code and the identity token belong to different accounts.".into());
            }
        }
        (claims, exchanged.refresh_token)
    } else {
        let token = presented
            .id_token
            .as_deref()
            .ok_or("The Apple callback has no identity token.")?;
        (
            tokens::verify(token, &client_id, &nonce)
                .await
                .map_err(|error| error.to_string())?,
            None,
        )
    };

    let recalled = sign_in::recall(&context.db, &presented.state)
        .await
        .map_err(|error| error.to_string())?;
    let account = inner
        .accounts
        .find_link_or_create(
            &context.db,
            AppleIdentity {
                email_verified: claims.email_is_verified(),
                subject: claims.sub,
                email: claims.email,
                name: clean_name(presented.name),
                client_id,
                refresh_token,
            },
            SignInContext::resolve(&context.session_user, recalled),
        )
        .await
        .map_err(|error| error.to_string())?;

    let destination = inner
        .accounts
        .destination(account.is_new, challenge.return_to.as_deref())
        .unwrap_or_else(|| {
            if account.is_new {
                inner.config.new_account_path.clone()
            } else {
                inner.config.signed_in_path.clone()
            }
        });
    let signed_in = AppleSignedIn {
        destination,
        is_new: account.is_new,
    };

    // An app's sign-in through the browser: the browser gets no session, the
    // app collects it with the code and its secret.
    if let Some(secret) = challenge.handoff_secret.as_deref() {
        let return_url = challenge
            .return_url
            .clone()
            .or_else(|| inner.config.android_return_url())
            .ok_or("No return link is configured for Sign in with Apple.")?;
        let code = hand_off(&context.db, secret, &account.user_id, &signed_in)
            .await
            .map_err(|error| error.to_string())?
            .ok_or("The sign-in could not be handed off.")?;
        return Ok(Outcome::HandOff(return_link(&return_url, &code)));
    }

    // A new session id: a native callback arrives with the session it had.
    sign_in::start_session(&context.auth_session, account.user_id);
    Ok(Outcome::Session(signed_in))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(credential: Option<&str>, state: Option<&str>, user: Option<&str>) -> CallbackForm {
        CallbackForm {
            code: Some("c".into()),
            id_token: Some("t".into()),
            state: state.map(str::to_owned),
            user: user.map(str::to_owned),
            credential: credential.map(str::to_owned),
        }
    }

    use surrealdb::engine::local::{Db, Mem};

    async fn database() -> Surreal<Db> {
        let db = Surreal::new::<Mem>(()).await.expect("in-memory database");
        db.use_ns("test").use_db("test").await.expect("namespace");
        db.query(crate::APPLE_SCHEMA)
            .await
            .expect("schema")
            .check()
            .expect("schema applies");
        db
    }

    #[tokio::test]
    async fn a_challenge_is_single_use() {
        let db = database().await;
        let issued = issue(
            &db,
            false,
            false,
            Some("https://a.example/cb".into()),
            Some("/games".into()),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(issued.state.len(), 40);
        assert_ne!(issued.state, issued.nonce);

        let taken = consume(&db, &issued.state)
            .await
            .unwrap()
            .expect("first use");
        assert_eq!(taken.nonce, issued.nonce);
        assert!(!taken.native);
        assert_eq!(taken.return_to.as_deref(), Some("/games"));
        assert_eq!(taken.redirect_uri.as_deref(), Some("https://a.example/cb"));
        assert!(
            consume(&db, &issued.state).await.unwrap().is_none(),
            "a replay finds nothing"
        );
        assert!(consume(&db, "never-issued").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_expired_challenge_is_refused_and_swept() {
        let db = database().await;
        let issued = issue(&db, true, false, None, None, None)
            .await
            .unwrap()
            .unwrap();
        db.query("UPDATE apple_challenge SET expires_at = time::now() - 1s")
            .await
            .unwrap()
            .check()
            .unwrap();
        assert!(consume(&db, &issued.state).await.unwrap().is_none());
        issue(&db, false, false, None, None, None)
            .await
            .unwrap()
            .unwrap();
        let left: Vec<serde_json::Value> = db
            .query("SELECT * FROM apple_challenge")
            .await
            .unwrap()
            .take(0)
            .unwrap();
        assert_eq!(left.len(), 1, "issuing swept the expired attempt");
    }

    #[test]
    fn the_callbacks_are_public_because_they_are_how_a_visitor_signs_in() {
        assert!(crate::is_public_endpoint(APPLE_PREPARE_PATH));
        assert!(crate::is_public_endpoint(APPLE_CALLBACK_PATH));
        assert!(crate::is_public_endpoint(APPLE_START_PATH));
        assert!(crate::is_public_endpoint(APPLE_HANDOFF_PATH));
        assert!(!crate::is_public_endpoint(
            "/api/v1/apple_signin_callback/extra"
        ));
    }

    #[test]
    fn a_web_post_reads_state_and_the_unsigned_name() {
        let presented = present(form(
            None,
            Some("s"),
            Some(r#"{"name":{"firstName":"Avery","lastName":"Green"},"email":"x@y.z"}"#),
        ))
        .unwrap();
        assert_eq!(presented.state, "s");
        assert_eq!(presented.name.as_deref(), Some("Avery Green"));
        assert!(present(form(None, None, None)).is_err());
    }

    #[test]
    fn a_native_post_reads_the_plugin_envelope() {
        let presented = present(form(
            Some(r#"{"identity_token":"t","authorization_code":"c","state":"s","display_name":"Avery"}"#),
            None,
            None,
        ))
        .unwrap();
        assert_eq!(presented.state, "s");
        assert_eq!(presented.name.as_deref(), Some("Avery"));
        assert!(present(form(Some("not json"), None, None)).is_err());
    }

    #[test]
    fn native_tokens_carry_the_hashed_nonce() {
        assert_eq!(expected_nonce("n", false), "n");
        assert_eq!(
            expected_nonce("nonce", true),
            "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304"
        );
    }

    #[test]
    fn a_release_web_flow_needs_a_real_origin() {
        // Without a Services ID there is no web flow and no return URL.
        assert_eq!(origin_problem(false, None, true), None);
        // A debug build falls back to localhost; a release build refuses.
        assert_eq!(origin_problem(true, None, false), None);
        let missing = origin_problem(true, None, true).expect("refused");
        assert!(missing.contains("APP_ORIGIN"), "{missing}");
        assert_eq!(
            origin_problem(true, Some("https://app.example.com"), true),
            None
        );
        assert_eq!(
            origin_problem(true, Some("https://app.example.com/"), true),
            None
        );
        for bad in ["app.example.com", "ftp://app.example.com", "https://"] {
            assert!(origin_problem(true, Some(bad), true).is_some(), "{bad}");
            assert!(origin_problem(true, Some(bad), false).is_some(), "{bad}");
        }
    }

    #[test]
    fn the_return_url_is_the_origin_and_the_callback_path() {
        let config = AppleConfig::new("/home", "/welcome").origin("https://app.example.com/");
        assert_eq!(
            config.redirect_uri().as_deref(),
            Some("https://app.example.com/api/v1/apple_signin_callback")
        );
        // A blank override falls through to the environment, which this test
        // does not set; tests are debug builds, so the fallback applies.
        if cfg!(debug_assertions) && tokens::env("APP_ORIGIN").is_none() {
            let blank = AppleConfig::new("/home", "/welcome").origin("  ");
            assert_eq!(
                blank.redirect_uri().as_deref(),
                Some("http://localhost:8080/api/v1/apple_signin_callback")
            );
        }
    }

    #[test]
    fn names_are_collapsed_and_bounded() {
        assert_eq!(
            clean_name(Some("  Avery\n Green ".into())).as_deref(),
            Some("Avery Green")
        );
        assert_eq!(clean_name(Some("   ".into())), None);
        assert_eq!(clean_name(None), None);
        assert_eq!(clean_name(Some("x".repeat(100))).unwrap().len(), 80);
    }

    #[tokio::test]
    async fn only_a_handoff_challenge_has_a_secret_and_a_start() {
        let db = database().await;
        let web = issue(
            &db,
            false,
            false,
            Some("https://a.example/cb".into()),
            None,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(web.handoff_secret, None);
        assert!(
            started(&db, &web.state).await.unwrap().is_none(),
            "the start path never sets the cookie for a web sign-in"
        );

        let app = issue(
            &db,
            false,
            true,
            Some("https://a.example/cb".into()),
            None,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        let secret = app.handoff_secret.clone().expect("a handoff secret");
        assert_eq!(secret.len(), 40);
        assert_ne!(secret, app.state);
        assert_ne!(secret, app.nonce);
        let start = started(&db, &app.state).await.unwrap().expect("startable");
        assert_eq!(start.nonce, app.nonce);
        assert_eq!(start.redirect_uri.as_deref(), Some("https://a.example/cb"));
        // Starting does not use the challenge up; the callback does.
        assert!(started(&db, &app.state).await.unwrap().is_some());
        let taken = consume(&db, &app.state).await.unwrap().expect("consumed");
        assert_eq!(taken.handoff_secret.as_deref(), Some(secret.as_str()));
        assert!(started(&db, &app.state).await.unwrap().is_none());
        assert_eq!(
            taken.return_url, None,
            "an Android handoff returns to the App Link"
        );
    }

    #[tokio::test]
    async fn a_desktop_handoff_keeps_its_loopback_return() {
        let db = database().await;
        let desktop = issue(
            &db,
            false,
            true,
            Some("https://a.example/cb".into()),
            None,
            Some(loopback_return_url(49152)),
        )
        .await
        .unwrap()
        .unwrap();
        let taken = consume(&db, &desktop.state)
            .await
            .unwrap()
            .expect("consumed");
        assert_eq!(taken.return_url.as_deref(), Some("http://127.0.0.1:49152/"));
        let link = return_link(taken.return_url.as_deref().unwrap(), "Ab12");
        assert_eq!(link, "http://127.0.0.1:49152/?g3_apple_handoff=Ab12");
        assert!(is_loopback(&link));
        assert_eq!(super::super::handoff_code(&link), Some("Ab12"));
        // The App Link is shown as a page, never redirected to.
        assert!(!is_loopback(
            "https://app.example.com/open?g3_apple_handoff=Ab12"
        ));
        assert!(!is_loopback("http://127.0.0.1.evil.example/"));
    }

    #[tokio::test]
    async fn a_handoff_is_collected_once_and_only_with_its_secret() {
        let db = database().await;
        let signed_in = AppleSignedIn {
            destination: "/home".into(),
            is_new: true,
        };
        let code = hand_off(&db, "secret", "k3j2h1", &signed_in)
            .await
            .unwrap()
            .expect("a code");
        assert_eq!(code.len(), 40);
        assert!(
            collect(&db, &code, "wrong").await.unwrap().is_none(),
            "the code alone is not enough"
        );
        let handed = collect(&db, &code, "secret")
            .await
            .unwrap()
            .expect("collected, the wrong secret did not use it up");
        assert_eq!(handed.user, "k3j2h1");
        assert!(handed.is_new);
        assert_eq!(handed.destination, "/home");
        assert!(
            collect(&db, &code, "secret").await.unwrap().is_none(),
            "single use"
        );
    }

    #[tokio::test]
    async fn an_expired_handoff_is_refused_and_swept() {
        let db = database().await;
        let signed_in = AppleSignedIn {
            destination: "/".into(),
            is_new: false,
        };
        let code = hand_off(&db, "s", "u", &signed_in).await.unwrap().unwrap();
        db.query("UPDATE apple_handoff SET expires_at = time::now() - 1s")
            .await
            .unwrap()
            .check()
            .unwrap();
        assert!(collect(&db, &code, "s").await.unwrap().is_none());
        hand_off(&db, "s", "u", &signed_in).await.unwrap().unwrap();
        let left: Vec<serde_json::Value> = db
            .query("SELECT * FROM apple_handoff")
            .await
            .unwrap()
            .take(0)
            .unwrap();
        assert_eq!(left.len(), 1, "handing off swept the expired one");
    }

    #[test]
    fn the_browser_starts_at_apple_with_the_challenge_and_the_web_return_url() {
        let url = authorize_url(
            "net.example.web",
            "https://app.example.com/api/v1/apple_signin_callback",
            "st",
            "no",
        );
        assert_eq!(
            url,
            "https://appleid.apple.com/auth/authorize?client_id=net.example.web\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fapi%2Fv1%2Fapple_signin_callback\
             &response_type=code%20id_token&scope=name%20email&response_mode=form_post\
             &state=st&nonce=no"
        );
        // The cookie the callback's double submit compares with `state`.
        let cookie = state_cookie("st");
        assert!(cookie.starts_with("apple_state=st;"));
        for part in ["Secure", "SameSite=None", "Path=/", "Max-Age=600"] {
            assert!(cookie.contains(part), "{cookie} lacks {part}");
        }
        assert_eq!(crate::csrf::DoubleSubmit::APPLE.cookie, "apple_state");
    }

    #[test]
    fn the_android_flow_starts_and_returns_on_the_public_origin() {
        let config = AppleConfig::new("/home", "/welcome").origin("https://app.example.com/");
        assert_eq!(
            config.start_url("st").as_deref(),
            Some("https://app.example.com/api/v1/apple_signin_start?state=st")
        );
        assert_eq!(
            config.android_return_url().as_deref(),
            Some("https://app.example.com/open")
        );
        let custom = config.return_url(" https://links.example.com/signed-in ");
        assert_eq!(
            custom.android_return_url().as_deref(),
            Some("https://links.example.com/signed-in")
        );
        assert_eq!(
            return_link("https://app.example.com/open", "Ab12"),
            "https://app.example.com/open?g3_apple_handoff=Ab12"
        );
        assert_eq!(
            super::super::handoff_code(&return_link("https://app.example.com/open", "Ab12")),
            Some("Ab12")
        );
    }

    #[test]
    fn the_handoff_page_links_back_and_runs_nothing() {
        let response = handoff_page("https://app.example.com/open?g3_apple_handoff=Ab12&x=\"<");
        let headers = response.headers();
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert!(
            headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .starts_with("default-src 'none'")
        );
        assert_eq!(escape_html("a&b\"<'>"), "a&amp;b&quot;&lt;&#39;&gt;");
    }
}
