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
//! g3-auth = "0.2"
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
//! let session_store = SessionStore::new(
//!     Some(SurrealSessionPool::new(Arc::clone(&db))),
//!     SessionConfig::default().with_secure(!cfg!(debug_assertions)),
//! )
//! .await?;
//!
//! dioxus::server::router(App)
//!     .layer(Extension(Arc::clone(&db)))
//!     .layer(from_fn_with_state(guard, require_session::<AppUser, Client>))
//!     .layer(AuthSessionLayer::<AppUser, Client>::new(Some(Arc::clone(&db))))
//!     .layer(SessionLayer::new(session_store))
//! ```
//!
//! Only the `server` feature pulls in the server side (axum, axum_session,
//! SurrealDB). Without it, [`public`] and [`PublicRoutes`] still compile, so
//! the same code builds for web and mobile.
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

pub mod credentials;

#[cfg(feature = "server")]
pub mod csrf;

#[cfg(feature = "google")]
pub mod google;

#[cfg(feature = "server")]
mod guard;

#[cfg(feature = "server")]
mod public;

#[cfg(feature = "rate-limit")]
pub mod rate_limit;

#[cfg(feature = "record-id")]
pub mod record_id;

mod routes;

#[cfg(feature = "server")]
mod session_store;

#[cfg(all(feature = "server", any(feature = "google", feature = "apple")))]
mod sign_in;

#[cfg(feature = "server")]
mod user;

#[cfg(feature = "server")]
pub use guard::{
    AuthGuard, UNAUTHORIZED_BODY, is_document_navigation, is_static_asset, require_session,
    unauthenticated_response,
};

#[cfg(feature = "server")]
pub use public::{PublicEndpoint, is_public_endpoint, public_endpoints};

#[cfg(all(feature = "record-id", not(feature = "server")))]
pub use record_id::client::{RecordId, RecordIdKey, Table};
pub use routes::PublicRoutes;

#[cfg(feature = "server")]
pub use session_store::SurrealSessionPool;

#[cfg(all(feature = "server", any(feature = "google", feature = "apple")))]
pub use sign_in::SignInContext;

#[cfg(feature = "server")]
pub use surrealdb_types::{RecordId, RecordIdKey, Table};

#[cfg(feature = "server")]
pub use user::{AuthSession, AuthSessionLayer, AuthUser, SessionContext, SessionUser};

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

/// The `sessions` table [`SurrealSessionPool`] reads and writes.
#[cfg(feature = "server")]
pub const SESSIONS_SCHEMA: &str = include_str!("sessions.surql");

#[cfg(all(test, feature = "server"))]
mod db_tests;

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
    dioxus_cookie::init();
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
