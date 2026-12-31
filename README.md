# g3-auth

[![CI](https://github.com/g3techhq/g3-auth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/g3techhq/g3-auth/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/g3-auth.svg)](https://crates.io/crates/g3-auth)
[![docs.rs](https://docs.rs/g3-auth/badge.svg)](https://docs.rs/g3-auth)
[![License](https://img.shields.io/crates/l/g3-auth.svg)](#license)

Session auth for Dioxus fullstack apps on SurrealDB, part of the g3 stack:
sessions stored in the database, the signed-in user on every request, and
a guard that denies by default.

## Setup

0.3 and later build against Dioxus `=0.8.0-alpha.4`; 0.2 is for Dioxus 0.7.9.

```toml
[dependencies]
dioxus = { version = "=0.8.0-alpha.4", features = ["fullstack", "router"] }
g3-auth = "0.10"

[features]
server = ["dioxus/server", "g3-auth/server"]
```

Sign-in from a hosted page needs hosted mode, which only the
[Gateway3B fork](https://github.com/Gateway3B/dioxus) of Dioxus has. With the
fork, turn on `hosted` beside it:

```toml
[features]
hosted-page = ["dioxus/hosted-page", "g3-auth/hosted"]
hosted-host = ["dioxus/hosted", "g3-auth/hosted"]
```

Only `server` pulls in the server side (axum, axum_session, SurrealDB).
Without it, `#[public]` and `PublicRoutes` still compile, so the same code
builds for web and mobile.

## Usage

### Revocation on other devices

Configure `AuthSessionLayer` with
`AuthConfig::<String>::default().set_cache(false)` when account deletion or an
`AuthUser::FILTER` change must take effect on the next request. The upstream
default is a sliding six-hour account cache; it can keep another device
authenticated after its account row has been deleted. Rechecking the database
revokes authorization; it does not by itself remove stored session payloads.

Account tracking is an opt-in addition to `SurrealSessionPool`. Apply the current
`SESSIONS_SCHEMA` before enabling it, retire all old untracked application writers,
and use `SurrealSessionPool::new(db).track_accounts::<AppUser>()` when building the
session store. It tracks String auth identifiers under the default
`user_auth_session_id` key. Apps using `AuthConfig::with_session_id` must use the
same key with `track_accounts_with_key::<AppUser>(key)` and account for any keys
used by earlier releases. The adapter requires the plaintext axum_session JSON
format; do not combine tracking with `SessionConfig::with_database_key`.

`index_account_sessions("sessions")` backfills older records without changing
their payloads or expiry. `retire_account_sessions("sessions", &account_id)`
permanently retires that non-reused account identity and removes its indexed and
legacy stored sessions. A transactional retirement fence prevents delayed tracked
responses from saving that identity again. Unknown/encrypted legacy payloads or
incompatible schema leave cleanup pending; do not report erasure as complete.

Retirement is for account erasure, not ordinary sign-out or password changes.
The app still owns account/content removal, provider revocation, private-data
inventory, completion evidence and offsite recovery. Keep the private
`auth_session_subject` retirement records in supported backups/replay, and review
their retention against the longest supported request/session/restore lifetime.
Never roll back to an untracked writer while relying on the retirement fence.

### Stay signed in on a phone

A native app's HTTP client forgets cookies when the process dies, so without
this every relaunch signs everyone out. Enable the feature for the platform and
call `init` first in `main` (it does nothing on the web and the server):

```toml
[features]
mobile = ["dioxus/mobile", "g3-auth/mobile"]   # or "g3-auth/desktop"
```

```rust
fn main() {
    g3_auth::init();
    dioxus::launch(App);
}
```

When an account is deleted, call `g3_auth::forget_native_session()` once the
server has answered: it removes the session cookie `init` persisted in the
Keychain or Keystore, so the next launch starts signed out even if the server's
reply did not clear it. It does nothing on the web. Data the app stored itself
through g3-native-plugins is the app's to clear with
`g3_native_plugins::clear_storage()`; g3-auth does not call it, because on the
web it empties the origin's whole `localStorage`. The crate docs list the
server's side of a deletion.

### Sign in with Google

```toml
g3-auth = { version = "0.10", features = ["google"] }

[features]
server = ["dioxus/server", "g3-auth/server"]
```

Put the button where it goes; it is Google's own button on the web, a
system account picker on Android, and Google's sign-in in the system's
authentication browser on iOS:

```rust
GoogleSignIn { on_signed_in: move |signed_in: GoogleSignedIn| { /* native only */ } }
```

On the server, say how a Google identity becomes one of your accounts and
merge the callback before the session layers:

```rust
struct Accounts;

#[async_trait]
impl GoogleAccounts<Client> for Accounts {
    async fn find_or_create(&self, db: &Surreal<Client>, who: GoogleIdentity) -> anyhow::Result<GoogleAccount> {
        // look up by who.subject; create the row if there is none
        Ok(GoogleAccount { user_id, is_new })
    }
}

dioxus::server::router(App)
    .merge(google_router::<AppUser, Client, _>(
        GoogleConfig::new("/home", "/welcome").sign_in_path("/sign-in"),
        Accounts,
    ))
    .layer(/* extension, guard, auth session, session store */)
```

The web client id is public and read from `GOOGLE_OAUTH_CLIENT_ID` at build
time by the client and at run time by the server. Android also needs an
Android OAuth client for the app's package and signing key in the same Google
Cloud project, or the system flow returns no token.

iOS signs in with an **iOS** OAuth client from the same project (Google
refuses OAuth in the app's WebView, and only an iOS client may redirect to an
app): `GOOGLE_IOS_CLIENT_ID` at build time for the button (or its
`ios_client_id` prop) and at run time for the server (or
`GoogleConfig::ios_client_id`), which then accepts ID tokens issued to either
client. Without it the iOS button stays disabled. Offer Sign in with Apple
beside it (App Store guideline 4.8).

On the web the button is the library's own, beside Apple's, and needs no script of
Google's. Add `<origin>/api/v1/google_signin_callback` to the web client's
authorized redirect URIs for every origin the app is served from.

The callback compares the `state` Google posts back with the button's cookie for
you, so a page cannot sign a visitor in with a token of its own.

A browser whose sign-in does not finish goes back to `sign_in_path`, and the
button there says why. Set `guest_path` too when guests save their account on
another page. An email that another account has is the one case with a sentence of
its own, so return an error when the database refuses it, and never link that
account.

Load `g3_auth::GOOGLE_SCHEMA`, which the web button cannot do without: it gets a
single-use nonce from
`GOOGLE_PREPARE_PATH`, Google signs it into the ID token, and the callback uses
it up, so a captured token cannot be posted again. A token carrying a nonce the
server did not issue, or already used, is refused. The Android and iOS
buttons ask for a nonce the same way and pass it to Credential Manager or
Google's authorization request. Tokens without
one (an older app build or page, or a server that issued none) still sign in
unless you set `GoogleConfig::require_nonce(true)`; turn it on once every
client in use sends one. Rate-limit
`GOOGLE_PREPARE_PATH` like Apple's prepare: each call stores a nonce.

### Sign in with Apple

```toml
g3-auth = { version = "0.10", features = ["google", "apple"] }
```

```rust
AppleSignIn {}  // Apple's redirect on the web, the system sheet on iOS, a Custom Tab on Android
```

```rust
struct Accounts;

#[async_trait]
impl AppleAccounts<Client> for Accounts {
    async fn find_or_create(&self, db: &Surreal<Client>, who: AppleIdentity) -> anyhow::Result<AppleAccount> {
        // look up by who.subject; create the row if there is none; keep
        // who.refresh_token and who.client_id to revoke on deletion
        Ok(AppleAccount { user_id, is_new })
    }
}

dioxus::server::router(App)
    .merge(apple_router::<AppUser, Client, _>(
        AppleConfig::new("/home", "/welcome").native_client_id("com.example.app"),
        Accounts,
    ))
    .layer(/* extension, guard, auth session, session store */)
```

Load `g3_auth::APPLE_SCHEMA` beside `SESSIONS_SCHEMA`. `APPLE_SERVICES_ID` is
the web Services ID, read at build time by the client and at run time by the
server; `APP_ORIGIN` is the public origin Apple returns to. A release build
with `APPLE_SERVICES_ID` set refuses to start (`apple_router` panics, naming
the variable) when `APP_ORIGIN` is missing or not an `http(s)` URL, instead of
sending web sign-ins to the debug fallback, `http://localhost:8080`. Add a Sign in with
Apple key (`APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_PRIVATE_KEY` or
`APPLE_PRIVATE_KEY_PATH`) and the server exchanges the authorization code with
Apple, which also gives you a refresh token. Call `apple::revoke_token` with it
when the account is deleted. Set the key before the first real sign-in: an
account that signs in without it gets no refresh token and cannot be revoked
until it signs in with Apple again, so `apple_router` logs a warning at startup
when the key is missing, incomplete or unreadable. Apple needs HTTPS and refuses `localhost`, so try
the web flow through a tunnel. The `apple` module docs list how each sign-in is
checked.

Android signs in on Apple's web page in a Custom Tab, with the web Services ID
and return URL, and the server hands the session back to the app: its page
links to the App Link `<APP_ORIGIN>/open?g3_apple_handoff=<code>`
(`AppleConfig::return_url` to change it), and the app trades that one-time
code, with a secret it kept from the start, for the session at
`APPLE_HANDOFF_PATH`. The app must claim `/open` as a verified App Link. See
[docs/native-sign-in.md](docs/native-sign-in.md) for the design.

### Keeping a guest's account

A guest who taps "Sign in with Google" or Apple should keep what they made.
Implement `find_link_or_create` beside `find_or_create`: it also gets a
`SignInContext` whose `signed_in_user` is whoever was signed in when the
sign-in started. When no account has the identity yet and that account is a
guest, attach the identity to it (check "is a guest" in the same `UPDATE`) and
return it with `is_new: false`; when another account has the identity, sign
into that one.

The web callbacks are cross-site posts the `SameSite=Lax` session cookie does
not reach, so the routers record who started each sign-in in a single-use
`sign_in_link` row. Load `g3_auth::SIGN_IN_LINK_SCHEMA` beside
`SESSIONS_SCHEMA`. The Google button posts to `GOOGLE_PREPARE_PATH` as it
renders, which sets an `HttpOnly` `g3_google_link` cookie only the callback
receives; a filter that strips `Set-Cookie` from API replies has to let it
through.

### Rate limits

Enable it in the app's `server` feature, not on the dependency, because it implies
g3-auth's `server` and a client build with that on pulls SurrealDB in:

```toml
[features]
server = ["g3-auth/server", "g3-auth/rate-limit"]
```

```rust
let limits = RateLimits::new()
    .client_ip_header_from_env("CLIENT_IP_HEADER") // e.g. cf-connecting-ip, when only Cloudflare can reach the app
    .limit(Limit::per_hour(&["/api/v1/sign_up_email"], KeyBy::ClientIp, 10))
    .limit(Limit::per_hour(&["/api/v1/sign_in_email"], KeyBy::ClientIp, 30));
let router = limits.apply(router);
```

A session-keyed limit only slows a browser: an attacker drops the cookie for a
fresh bucket. Key the sign-in and sign-up endpoints on the address.

### Record ids

Row types shared by the server and the client hold SurrealDB `RecordId`s.
Decoding SurrealDB's `RecordId` compiles all of SurrealDB's `Value` into the
wasm, regexes and geometry included, because a key may hold any value. Use
`g3_auth::RecordId` instead: SurrealDB's own type when `server` is on, and on
web and mobile a copy with the same serde shape that only models string,
number and UUID keys. It implements `SurrealValue` and `ToSql`, so
`derive(SurrealValue)` and queries keep working.

```toml
[dependencies]
g3-auth = { version = "0.10", features = ["record-id"] }
```

```rust
use g3_auth::RecordId;

let id = RecordId::new("media", "tmdb_movie_603");
```

In media-mancer this took about a megabyte off the wasm and 227 KB off the
brotli download. A key that is an array, object or range fails to decode on
the client rather than being misread.

### The guard


Every request needs a signed-in user unless it is for a static asset, or a
page or server function marked `#[public]`:

```rust
/// The splash asks this before it knows whether anyone is signed in.
#[g3_auth::public]
#[get("/api/v1/is_signed_in", ctx: SessionContext)]
pub async fn is_signed_in() -> Result<bool> {
    Ok(!ctx.session_user.anonymous)
}
```

Pages are marked on the route enum, next to `#[route]`:

```rust
#[derive(Clone, Routable, PartialEq, PublicRoutes)]
enum Route {
    #[redirect("/:..segments", |segments: Vec<String>| Route::Splash {})]
    #[public]
    #[route("/")]
    Splash {},
    #[nest("/games/:game_id")]
        #[public]
        #[route("/join")]
        JoinGame { game_id: String },
    #[end_nest]
    #[route("/home")]
    Home {},
}
```

Forgetting `#[public]` is the safe mistake: a signed-out caller gets a `401`
JSON body the client can decode, and a signed-out page load is redirected
to the splash. Opening an endpoint up is one reviewable line next to the
function or page, not an edit to a list somewhere else.
`g3_auth::public_endpoints()` and `Route::PUBLIC_PATTERNS` list them all, for
pinning in a test.

Setup, innermost layer first:

```rust
use g3_auth::{AuthGuard, AuthSessionLayer, AuthUser, DbPool, DbPoolConfig, PublicRoutes, SessionLayer, lease_db, require_session};

pub enum AppUser {}
impl AuthUser for AppUser {} // table `user`, name field `display_name`

pub type SessionContext = g3_auth::SessionContext<AppUser, Client>;

// Panics at startup if the splash isn't `#[public]`: the redirect would loop.
let guard = AuthGuard::for_routes(Route::Splash {});

// `open` signs a connection in and selects its namespace and database.
let pool = DbPool::connect(DbPoolConfig::from_env()?, open).await?;

dioxus::server::router(App)
    .layer(from_fn_with_state(pool.clone(), lease_db::<Client>))
    .layer(from_fn_with_state(guard, require_session::<AppUser, Client>))
    .layer(AuthSessionLayer::<AppUser, Client>::new(Some(pool.clone())))
    .layer(SessionLayer::new(session_store))
```

`lease_db` gives each request the least busy pooled connection as
`Extension(Arc<Surreal<C>>)`, so `SessionContext` and other extractors are
unchanged. The pool opens connections on demand between `SURREALDB_POOL_MIN`
(default 1) and `SURREALDB_POOL_MAX` (default: the minimum), growing when
every connection has `SURREALDB_POOL_GROW_AT` requests in flight (default 2)
and closing extras after `SURREALDB_POOL_IDLE_SECS` idle (default 300). Each
app on a database has its own pool, so keep the total across apps near 1 to
1.5 connections per database core: past that, throughput falls.

The pool checks each connection every `SURREALDB_POOL_HEALTH_SECS` (default
10; 0 turns it off) and replaces one that fails two checks in a row; leases
skip a connection known to be dead. `lease_db` answers 503 (with
`Retry-After: 5`) to a request still running after
`SURREALDB_REQUEST_TIMEOUT_SECS` (default 60; 0 turns it off) and has its
connection checked at once. Without these, a connection the server dropped
(SurrealDB 4.1 closes a WebSocket that misses three pings, which a CPU-starved
app can) left every request on it waiting forever.

The limit cancels a handler where it stands, so give honestly long routes
their own: `pool.with_request_timeout(&["/api/v1/import_csv"], Duration::ZERO)`
(zero is no limit; a path is the route's pattern, like `/api/v1/videos/{id}`).

Sessions live in SurrealDB through `SurrealSessionPool`; load
`g3_auth::SESSIONS_SCHEMA` for its table. Mark the session cookie `Secure` in
production: `SessionConfig::default().with_secure(!cfg!(debug_assertions))`.

Use `g3_auth::SessionLayer`, not `axum_session::SessionLayer`: without it, a
request of the same browser that overlaps a sign-in or sign-out can undo it.
Under `/api/`, only the answer that signed someone in or out sets the session
cookie, so an app needs no list of those routes; others renew it once a week, and
are `private, no-store` unless they say otherwise.
The layer covers one server process. **With several servers on one database, a
sign-out does not reach the others at once.** Each keeps a copy of every session
it has served and drops it after an hour without requests for that session, so
until then the old session id still signs in there. A password reset and an
account deletion do reach them, because the account is read on every request
(`enforce_credential_epoch`, and `AuthConfig::set_cache(false)`).
`SessionConfig::with_memory_lifetime` shortens the hour; zero reads the session
from the database for every request.

The derive matches request paths against the marked routes' own patterns and
never parses a path into the enum: a catch-all
`#[redirect("/:..segments", ..)]` parses *every* path, including every `/api/`
one, as its target, so "parses as the splash" would open the whole app. For
the same reason it refuses `#[public]` on a top-level catch-all route.

A server function called during server-side rendering runs without any
middleware, so the guard covers HTTP requests only. Functions acting on
"the current user" should still check `session_user.anonymous`.

## Account email delivery

With the `email` feature, `g3_auth::email::Mailer::from_env()` sends through
Resend's official `resend-rs` SDK over HTTPS. Set `RESEND_API_KEY` to a
sending-only API key, `RESEND_FROM` to a verified sender such as
`App <noreply@mail.example.com>`, and optionally `RESEND_REPLY_TO` to a
support inbox. Build one mailer at startup and clone it to share the SDK's
connection pool and rate limiter. `Mailer::resend(api_key, from)` configures
it directly. Messages include both plain text and HTML; delivery times out
after 15 seconds.

Existing `SMTP_HOST=smtp.resend.com` deployments also use the SDK, with
`SMTP_PASSWORD` as the API key. `SMTP_FROM` and `SMTP_REPLY_TO` remain
aliases; the `RESEND_*` settings take priority. Other SMTP hosts and
`Mailer::smtp` remain supported. With no delivery configuration, debug
builds log messages (including account links); release builds return
`MailerError::NotConfigured`. `Mailer::memory()` keeps messages for tests.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your
option.
