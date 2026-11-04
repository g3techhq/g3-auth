//! "Sign in with Google", all batteries included: a button for every
//! platform and the callback behind it.
//!
//! ```ignore
//! // Anywhere in a screen:
//! GoogleSignIn { on_signed_in: move |signed_in: GoogleSignedIn| { .. } }
//! ```
//!
//! ```ignore
//! // Once, in `main`, before the layers (so the session wraps it):
//! let router = dioxus::server::router(App)
//!     .merge(g3_auth::google::google_router::<AppUser, Client, _>(
//!         GoogleConfig::new("/home", "/signin/settings"),
//!         MyAccounts,
//!     ))
//!     .layer(..);
//! ```
//!
//! # Replay protection
//!
//! The web button asks [`GOOGLE_PREPARE_PATH`] for a single-use nonce (kept
//! for an hour in the [`GOOGLE_SCHEMA`](crate::GOOGLE_SCHEMA) table, and
//! renewed by the page well before then) and hands it to Google, which signs
//! it into the ID token. The callback consumes it, so a token captured on the
//! way cannot be posted again. A token without a nonce is still accepted
//! unless [`GoogleConfig::require_nonce`] is on. The Android button asks
//! for a nonce the same way and hands it to Credential Manager; it signs in
//! without one when the server issues none. Builds of an app from before
//! nonces, and pages from before this release, send none either: turn
//! `require_nonce` on once every client in use sends one.
//!
//! The client id is the **web** OAuth client's, public, and read from the
//! `GOOGLE_OAUTH_CLIENT_ID` environment variable: at build time by the
//! client (see [`client_id`]) and at run time by the server. Android needs an
//! Android OAuth client for the app's package and signing key in the same
//! Google Cloud project, or the system flow returns no token.

mod component;

#[cfg(feature = "server")]
mod server;

use serde::{Deserialize, Serialize};

pub use component::{GoogleSignIn, GoogleSignInProps};

#[cfg(feature = "server")]
pub use server::{GoogleAccount, GoogleAccounts, GoogleConfig, GoogleIdentity, google_router};

/// Where the web button records who is signed in before the visitor leaves for
/// Google, so a guest's account can be kept (see
/// [`SignInContext`](crate::SignInContext)). Public: a signed-out visitor's
/// request clears what an earlier one left.
pub const GOOGLE_PREPARE_PATH: &str = "/api/v1/google_signin_prepare";

/// What [`GOOGLE_PREPARE_PATH`] answers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GooglePrepared {
    /// The single-use nonce the ID token must carry, which the web button
    /// hands to Google. `None` when the server could not issue one (no
    /// [`GOOGLE_SCHEMA`](crate::GOOGLE_SCHEMA) table); the sign-in then goes
    /// ahead without a nonce unless [`GoogleConfig::require_nonce`] is on.
    #[serde(default)]
    pub nonce: Option<String>,
}

/// Where Google, and the Android flow, post the signed ID token. Public: the
/// guard lets it through because the request is how a visitor becomes
/// signed in.
pub const GOOGLE_CALLBACK_PATH: &str = "/api/v1/google_signin_callback";

/// The form body Google (and the native flow) posts to
/// [`GOOGLE_CALLBACK_PATH`].
#[derive(Serialize, Deserialize)]
pub struct GoogleCallback {
    /// The signed ID token.
    pub credential: String,
}

/// What a native sign-in answers: where the server would have redirected the
/// browser. A web sign-in never sees this, the browser follows the redirect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleSignedIn {
    /// The path to show next: [`GoogleConfig`]'s signed-in path, or its
    /// new-account path the first time.
    pub destination: String,
    /// Whether this sign-in created the account.
    pub is_new: bool,
}

/// The Google OAuth web client id, if one is configured. Compiled into the
/// client (`option_env!`, so it has to be in the environment of `dx build`,
/// not just a `.env` file), read from the environment at run time on the
/// server.
pub fn client_id() -> Option<&'static str> {
    const BUILT_IN: Option<&str> = option_env!("GOOGLE_OAUTH_CLIENT_ID");
    BUILT_IN.filter(|id| !id.trim().is_empty())
}
