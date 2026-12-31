#![warn(missing_docs)]

//! Session auth for Dioxus fullstack apps on SurrealDB: sessions stored in
//! the database, a signed-in user on every request, and a guard that denies
//! by default.
//!
//! # The guard
//!
//! Every request needs a signed-in user unless it is for:
//!
//! - a static asset or `/.well-known/` file ([`is_static_asset`]),
//! - a page marked `#[public]` in the app's [`PublicRoutes`] enum, or
//! - a server function marked [`public`]:
//!
//! ```ignore
//! /// The splash asks this before it knows whether anyone is signed in.
//! #[g3_auth::public]
//! #[get("/api/v1/is_signed_in", ctx: SessionContext)]
//! pub async fn is_signed_in() -> Result<bool> {
//!     Ok(!ctx.session_user.anonymous)
//! }
//! ```
//!
//! Forgetting `#[public]` is the safe mistake: a signed-out caller gets a
//! `401`, which the page can see and act on. A signed-out page load is
//! redirected to the splash instead ([`is_document_navigation`]).
//!
//! Pages are marked the same way, on the route enum:
//!
//! ```ignore
//! #[derive(Clone, Routable, PartialEq, PublicRoutes)]
//! enum Route {
//!     #[redirect("/:..segments", |segments: Vec<String>| Route::Splash {})]
//!     #[public]
//!     #[route("/")]
//!     Splash {},
//!     #[nest("/games/:game_id")]
//!         #[public]
//!         #[route("/join")]
//!         JoinGame { game_id: String },
//!     #[end_nest]
//!     #[route("/home")]
//!     Home {},
//! }
//! ```
//!
//! # Setup
//!
//! ```toml
//! [dependencies]
//! g3-auth = "0.3"
//!
//! [features]
//! server = ["dioxus/server", "g3-auth/server"]
//! ```
//!
//! Load [`SESSIONS_SCHEMA`] into the database (or copy it into the app's
//! schema), describe the account table with [`AuthUser`], and build the
//! router, innermost layer first:
//!
//! ```ignore
//! pub enum AppUser {}
//! impl AuthUser for AppUser {}
//!
//! // Panics at startup if the splash isn't `#[public]`: the redirect would loop.
//! let guard = AuthGuard::for_routes(Route::Splash {});
//!
//! // `open` signs a new connection in and selects its namespace and database.
//! // Sized from SURREALDB_POOL_MIN / _MAX (default: one connection).
//! let pool = DbPool::connect(DbPoolConfig::from_env()?, open).await?;
//!
//! let session_store = SessionStore::new(
//!     Some(SurrealSessionPool::new(pool.clone())),
//!     SessionConfig::default().with_secure(!cfg!(debug_assertions)),
//! )
//! .await?;
//!
//! dioxus::server::router(App)
//!     // Leases a connection per request; extractors see `Extension(Arc<Surreal<C>>)`.
//!     .layer(from_fn_with_state(pool.clone(), lease_db::<Client>))
//!     .layer(from_fn_with_state(guard, require_session::<AppUser, Client>))
//!     .layer(AuthSessionLayer::<AppUser, Client>::new(Some(pool.clone())))
//!     .layer(SessionLayer::new(session_store))
//! ```
//!
//! [`SessionLayer`] is this crate's, not `axum_session::SessionLayer`: it
//! keeps a sign-in or sign-out whole while other requests of the same browser
//! are in flight, within one server process.
//!
//! # Connection pool
//!
//! [`DbPool`] keeps `SURREALDB_POOL_MIN` connections open (default 1) and
//! opens another in the background whenever every open one already has
//! `SURREALDB_POOL_GROW_AT` requests in flight (default 2), up to
//! `SURREALDB_POOL_MAX` (default: the minimum). Connections above the minimum
//! close after `SURREALDB_POOL_IDLE_SECS` idle (default 300). Every app on a
//! database has its own pool, so size the maximum for the database's cores
//! across all of them: about 1 to 1.5 connections per core in total. Past that,
//! throughput falls. An `Arc<Surreal<C>>` converts into a fixed pool of that
//! one connection, for tests and tools. Never clone a `Surreal<C>` itself:
//! each clone replays a sign-in on the socket.
//!
//! Only the `server` feature pulls in the server side (axum, axum_session,
//! SurrealDB). Without it, [`public`] and [`PublicRoutes`] still compile, so
//! the same code builds for web and mobile.
//!
//! # Deleting an account
//!
//! g3-auth's part of an account deletion, beside the app's own data:
//!
//! - **Sessions on every device**: with account tracking on,
//!   `SurrealSessionPool::retire_account_sessions` removes the account's
//!   stored sessions and keeps a delayed response from saving one again.
//! - **Apple**: revoke the stored refresh token with `apple::revoke_token`
//!   (App Store guideline 5.1.1(v)).
//! - **Sign-in links**: delete the account's `sign_in_link` rows
//!   (`DELETE sign_in_link WHERE user = $key`); they expire within the hour
//!   anyway.
//! - **Email links** (with `email`): delete its `account_token` rows
//!   (`DELETE account_token WHERE owner = $account`).
//! - **The app on the phone**: call [`forget_native_session`] after the server
//!   answers, so the Keychain or Keystore copy of the session cookie goes too.
//!   Anything the app stored itself through g3-native-plugins is cleared with
//!   `g3_native_plugins::clear_storage()`. g3-auth does not call it for you:
//!   on the web it empties the whole origin's `localStorage`, which is the
//!   app's call to make.
//!
//! # What the guard does not cover
//!
//! A server function called during server-side rendering runs directly,
//! without any middleware, so the guard only applies to HTTP requests. A
//! public page that renders a private server function would run it for a
//! signed-out visitor. Functions that act on "the current user" should still
//! check `session_user.anonymous` rather than trust that they were guarded.

#[cfg(feature = "apple")]
pub mod apple;

#[cfg(any(feature = "apple", feature = "google"))]
mod app_signin;

#[cfg(any(feature = "apple", feature = "google"))]
mod provider_button;

pub mod credentials;

#[cfg(feature = "server")]
pub mod csrf;

#[cfg(feature = "email")]
pub mod email;

#[cfg(feature = "google")]
pub mod google;

#[cfg(feature = "server")]
mod db_pool;

#[cfg(feature = "server")]
mod guard;

#[cfg(feature = "native-jar")]
mod native_jar;

#[cfg(feature = "server")]
mod public;

#[cfg(feature = "rate-limit")]
pub mod rate_limit;

#[cfg(feature = "record-id")]
pub mod record_id;

mod routes;

#[cfg(feature = "server")]
mod session_layer;

#[cfg(feature = "server")]
mod session_store;

#[cfg(all(feature = "server", any(feature = "google", feature = "apple")))]
mod sign_in;

#[cfg(feature = "server")]
mod traced;

#[cfg(feature = "server")]
mod user;

#[cfg(feature = "server")]
pub use guard::{
    AuthGuard, UNAUTHORIZED_BODY, is_document_navigation, is_static_asset, require_session,
    unauthenticated_response,
};

#[cfg(feature = "server")]
pub use db_pool::{DbLease, DbPool, DbPoolConfig, lease_db};

#[cfg(feature = "server")]
pub use public::{PublicEndpoint, is_public_endpoint, public_endpoints};

#[cfg(all(feature = "record-id", not(feature = "server")))]
pub use record_id::client::{RecordId, RecordIdKey, Table};
pub use routes::PublicRoutes;

#[cfg(feature = "server")]
pub use session_layer::SessionLayer;

#[cfg(feature = "server")]
pub use session_store::SurrealSessionPool;

#[cfg(all(feature = "server", any(feature = "google", feature = "apple")))]
pub use sign_in::SignInContext;

#[cfg(feature = "server")]
pub use surrealdb_types::{RecordId, RecordIdKey, Table};

#[cfg(feature = "server")]
pub use user::{
    AuthSession, AuthSessionLayer, AuthUser, RequestSession, SessionContext, SessionUser,
};

/// The `apple_challenge` table [`apple::apple_router`] keeps each sign-in
/// attempt in. Load it with [`SESSIONS_SCHEMA`].
#[cfg(all(feature = "server", feature = "apple"))]
pub const APPLE_SCHEMA: &str = include_str!("apple.surql");

/// The `google_nonce` table [`google::google_router`] keeps each web
/// sign-in's single-use nonce in. Load it with [`SESSIONS_SCHEMA`]. Without it
/// (in a database that refuses undefined tables) the web button signs in
/// without a nonce, as before.
#[cfg(all(feature = "server", feature = "google"))]
pub const GOOGLE_SCHEMA: &str = include_str!("google.surql");

/// The `sign_in_link` table the Google and Apple routers record who started
/// a sign-in in (see [`SignInContext`]). Load it with [`SESSIONS_SCHEMA`].
#[cfg(all(feature = "server", any(feature = "google", feature = "apple")))]
pub const SIGN_IN_LINK_SCHEMA: &str = include_str!("sign_in_link.surql");

/// The `account_token` table [`email`] keeps its single-use verification and
/// password-reset links in. Load it with [`SESSIONS_SCHEMA`].
#[cfg(feature = "email")]
pub const ACCOUNT_TOKEN_SCHEMA: &str = include_str!("account_token.surql");

/// The `sessions` table [`SurrealSessionPool`] reads and writes.
#[cfg(feature = "server")]
pub const SESSIONS_SCHEMA: &str = include_str!("sessions.surql");

#[cfg(all(test, feature = "server"))]
mod db_tests;

#[cfg(all(test, feature = "server"))]
mod session_overlap_tests;

pub use g3_auth_macros::public;

/// Makes the session survive a relaunch on a phone or desktop app. Call it
/// first in `main`, before launch and before anything can make a request;
/// it does nothing on the web and the server, so no `cfg` is needed:
///
/// ```ignore
/// fn main() {
///     g3_auth::init();
///     dioxus::launch(App);
/// }
/// ```
///
/// A native HTTP client has no browser cookie jar. Without a persistent one,
/// sign-in succeeds, the app works, and the next launch finds nobody signed in
/// (a guest, who cannot sign back in, loses the account). Needs the app's
/// `mobile` or `desktop` feature to enable `g3-auth/mobile` or
/// `g3-auth/desktop`.
pub fn init() {
    #[cfg(any(feature = "mobile", feature = "desktop"))]
    native_jar::init();
}

/// Forgets the session a phone or desktop app keeps between launches: the
/// session cookie [`init`] persists in the Keychain (iOS, macOS), the
/// Keystore-encrypted store (Android) or the OS keyring. Call it once the
/// server has deleted the account (or signed the visitor out), so the next
/// launch starts signed out even if the server's reply never cleared the
/// cookie. Does nothing on the web and the server, where the server's
/// `Set-Cookie` clears the browser's copy, and without `mobile` or `desktop`.
///
/// ```ignore
/// delete_account().await?;
/// g3_auth::forget_native_session()?;
/// ```
///
/// Clears axum_session's default cookie names, `session` and `store`; an app
/// that renamed them (`SessionConfig::with_session_name`) calls
/// [`forget_native_cookies`] with its names. It only touches what g3-auth
/// stores: data the app kept through g3-native-plugins is the app's to clear
/// with `g3_native_plugins::clear_storage()` (on the web that empties the
/// origin's whole `localStorage`, so g3-auth never calls it), and the
/// account's Apple grant is revoked on the server (`apple::revoke_token`).
///
/// # Errors
///
/// When the cookie store cannot be written, or [`init`] was not called.
pub fn forget_native_session() -> Result<(), String> {
    forget_native_cookies(&["session", "store"])
}

/// [`forget_native_session`] for cookies with other names.
///
/// # Errors
///
/// When the cookie store cannot be written, or [`init`] was not called.
pub fn forget_native_cookies(names: &[&str]) -> Result<(), String> {
    #[cfg(any(feature = "mobile", feature = "desktop"))]
    for name in names {
        native_jar::clear(name)?;
    }
    #[cfg(not(any(feature = "mobile", feature = "desktop")))]
    let _ = names;
    Ok(())
}

/// Support for the code the macros generate. Not public API.
#[doc(hidden)]
pub mod __private {
    #[cfg(feature = "server")]
    pub use inventory;

    /// Registers a [`public`](crate::public) path; nothing outside a server
    /// build, where there is no guard to consult.
    pub use crate::__g3_auth_public_endpoint as public_endpoint;
}

#[doc(hidden)]
#[macro_export]
#[cfg(feature = "server")]
macro_rules! __g3_auth_public_endpoint {
    ($path:literal) => {
        const _: () = {
            $crate::__private::inventory::submit! {
                $crate::PublicEndpoint::new($path)
            }
        };
    };
}

#[doc(hidden)]
#[macro_export]
#[cfg(not(feature = "server"))]
macro_rules! __g3_auth_public_endpoint {
    ($path:literal) => {};
}

#[cfg(all(test, not(any(feature = "mobile", feature = "desktop"))))]
mod tests {
    #[test]
    fn forgetting_the_native_session_is_a_no_op_without_a_native_store() {
        assert_eq!(super::forget_native_session(), Ok(()));
        assert_eq!(super::forget_native_cookies(&["custom"]), Ok(()));
    }
}
