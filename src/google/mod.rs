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
//! unless [`GoogleConfig::require_nonce`] is on. The Android and iOS buttons
//! ask for a nonce the same way and hand it to Credential Manager or Google's
//! authorization request; they sign in without one when the server issues
//! none. Builds of an app from before
//! nonces, and pages from before this release, send none either: turn
//! `require_nonce` on once every client in use sends one.
//!
//! The client id is the **web** OAuth client's, public, and read from the
//! `GOOGLE_OAUTH_CLIENT_ID` environment variable: at build time by the
//! client (see [`client_id`]) and at run time by the server. Android needs an
//! Android OAuth client for the app's package and signing key in the same
//! Google Cloud project, or the system flow returns no token.
//!
//! # iOS
//!
//! Google refuses OAuth in an embedded WebView, which is what an app's UI is,
//! so the iOS button signs in in the system's authentication browser
//! (`ASWebAuthenticationSession`, through g3-native-plugins): Google's
//! authorization code with PKCE, for an **iOS** OAuth client in the same
//! project, exchanged on the device for an ID token. The token is posted to
//! the same callback as Android's, with the same nonce, and names the iOS
//! client as its audience, so the server must know that client too:
//! `GOOGLE_IOS_CLIENT_ID` at build time for the button and at run time for
//! the server (or [`GoogleConfig::ios_client_id`]). App Store guideline 4.8
//! asks for Sign in with Apple wherever Google is offered on iOS.
//!
//! # Desktop
//!
//! A desktop app has no page origin for Google's web button (Dioxus Native
//! runs no script, and Google refuses an embedded web view), so with the
//! `google-desktop` feature the button signs in in the system browser:
//! Google's authorization code with PKCE for a **Desktop app** OAuth client,
//! redirected to a listener on `127.0.0.1` and exchanged in the app for an
//! ID token (RFC 8252). The token goes to the same callback with the same
//! nonce. Set `GOOGLE_DESKTOP_CLIENT_ID` and `GOOGLE_DESKTOP_CLIENT_SECRET` at
//! build time, and `GOOGLE_DESKTOP_CLIENT_ID` on the server (or
//! [`GoogleConfig::desktop_client_id`]), which accepts tokens issued to it.

mod component;

#[cfg(all(
    feature = "google-desktop",
    not(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))
))]
mod desktop;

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

/// The Google OAuth **iOS** client id, if one is configured: the client the
/// iOS button signs in with ([`GoogleSignIn`]'s `ios_client_id`). Compiled into
/// the client from `GOOGLE_IOS_CLIENT_ID` like [`client_id`], and read from the
/// environment at run time by the server, which accepts tokens issued to it
/// beside the web client's.
pub fn ios_client_id() -> Option<&'static str> {
    const BUILT_IN: Option<&str> = option_env!("GOOGLE_IOS_CLIENT_ID");
    BUILT_IN.filter(|id| !id.trim().is_empty())
}

/// The Google OAuth **desktop** client id and its secret, if configured: the
/// client a desktop app on Dioxus Native signs in with, in the system browser
/// (see [`GoogleSignIn`]). Compiled in from `GOOGLE_DESKTOP_CLIENT_ID` like
/// [`client_id`]; the server reads the id from the environment and accepts
/// tokens issued to it. Google gives a desktop client a secret it does not
/// treat as confidential (it ships in every copy of the app; PKCE is what
/// protects the exchange), compiled in from `GOOGLE_DESKTOP_CLIENT_SECRET`.
pub fn desktop_client_id() -> Option<&'static str> {
    const BUILT_IN: Option<&str> = option_env!("GOOGLE_DESKTOP_CLIENT_ID");
    BUILT_IN.filter(|id| !id.trim().is_empty())
}

/// The desktop client's secret, compiled in from
/// `GOOGLE_DESKTOP_CLIENT_SECRET` (see [`desktop_client_id`]).
#[cfg(all(
    feature = "google-desktop",
    not(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))
))]
fn desktop_client_secret() -> Option<&'static str> {
    const BUILT_IN: Option<&str> = option_env!("GOOGLE_DESKTOP_CLIENT_SECRET");
    BUILT_IN.filter(|secret| !secret.trim().is_empty())
}

/// The Google OAuth web client id, if one is configured. Compiled into the
/// client (`option_env!`, so it has to be in the environment of `dx build`,
/// not just a `.env` file), read from the environment at run time on the
/// server.
pub fn client_id() -> Option<&'static str> {
    const BUILT_IN: Option<&str> = option_env!("GOOGLE_OAUTH_CLIENT_ID");
    BUILT_IN.filter(|id| !id.trim().is_empty())
}
