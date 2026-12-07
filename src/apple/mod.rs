//! "Sign in with Apple", all batteries included: a button for the web and iOS
//! and the endpoints behind it.
//!
//! ```ignore
//! // Anywhere in a screen:
//! AppleSignIn {}
//! ```
//!
//! ```ignore
//! // Once, in `main`, before the layers (so the session wraps it):
//! let router = dioxus::server::router(App)
//!     .merge(g3_auth::apple::apple_router::<AppUser, Client, _>(
//!         AppleConfig::new("/home", "/signin/settings"),
//!         MyAccounts,
//!     ))
//!     .layer(..);
//! ```
//!
//! Load [`APPLE_SCHEMA`](crate::APPLE_SCHEMA) with the sessions schema: it holds
//! the one-time challenge each attempt starts with.
//!
//! # How a sign-in is checked
//!
//! 1. The button asks [`APPLE_PREPARE_PATH`] for a single-use `state` and
//!    `nonce`, kept in the database for ten minutes. The web page also stores
//!    the `state` in an `apple_state` cookie before it leaves.
//! 2. Apple posts the result to [`APPLE_CALLBACK_PATH`] from its own page. The
//!    session cookie is `SameSite=Lax` and so is not sent, which means nothing
//!    but that cookie and the `state` can tie the post to the browser that
//!    started it: [`csrf`](crate::csrf) rejects a browser post whose cookie
//!    and `state` differ.
//! 3. The challenge is consumed (a replay finds nothing), and the identity token
//!    is verified against Apple's keys: signature, issuer, audience, expiry and
//!    the challenge's nonce. With a signing key configured the authorization
//!    code is exchanged with Apple too, and the token it returns is the one
//!    that counts.
//!
//! # Android
//!
//! Android has no Apple account to ask, so Apple's own web page signs in, in a
//! Custom Tab (the browser, not the app's WebView), and the server hands the
//! session back to the app:
//!
//! 1. The app asks [`APPLE_PREPARE_PATH`] for a challenge with
//!    [`ApplePrepare::handoff`]. Besides `state` and `nonce`, the server keeps a
//!    handoff secret and answers with it, the tab's start URL and the return
//!    link ([`AppleHandoff`]).
//! 2. The tab opens [`APPLE_START_PATH`], which sets the `apple_state` cookie
//!    in the browser (only for a handoff challenge) and redirects to Apple.
//! 3. Apple posts to [`APPLE_CALLBACK_PATH`] as on the web, checked the same
//!    way, with the same return URL. For a handoff challenge the browser gets
//!    no session: the server keeps the signed-in account under a one-time code
//!    for five minutes and shows a page whose button opens the return link,
//!    `<origin>/open?g3_apple_handoff=<code>`, an App Link the app claims.
//! 4. The app posts the code **and** its secret to [`APPLE_HANDOFF_PATH`] and
//!    gets the session. The code alone is useless: a link that reaches another
//!    app, or a victim's sign-in on a challenge an attacker prepared, does not
//!    sign anyone in without the secret, which only the app that prepared the
//!    attempt holds and which never enters the browser.
//!
//! It needs the web flow's Services ID and return URL (nothing new at Apple),
//! and an App Link Android has verified: an unverified one opens in the
//! browser, and the attempt fails safe (nobody is signed in).
//!
//! # Desktop
//!
//! A desktop app (with the `apple-desktop` feature) runs the Android flow in
//! the system browser. Apple takes only HTTPS return URLs, so Apple still
//! returns to the server; what changes is the last hop. The app asks with
//! [`ApplePrepare::loopback_port`], the port of a listener it holds on
//! `127.0.0.1`, and once Apple's post checks out the server redirects the
//! browser to `http://127.0.0.1:<port>/?g3_apple_handoff=<code>` instead of
//! showing the App Link's page. The app redeems the code with its secret as
//! on Android, so a code that reaches another program on the machine is as
//! useless as one that reaches another app.
//!
//! # Configuration
//!
//! | Variable | |
//! | --- | --- |
//! | `APPLE_SERVICES_ID` | The web Services ID. Required, at build time for the button and at run time for the server. |
//! | `APP_ORIGIN` | The public origin Apple returns to; its return URL is `<origin>/api/v1/apple_signin_callback` (or [`AppleConfig::origin`]). Required in a release build with a Services ID: [`apple_router`] panics at startup without it rather than send visitors to the debug fallback, `http://localhost:8080`. |
//! | `APPLE_BUNDLE_ID` | The iOS app's bundle id, the audience of native tokens (or [`AppleConfig::native_client_id`]). |
//! | `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_PRIVATE_KEY` or `APPLE_PRIVATE_KEY_PATH` | A Sign in with Apple key. Turns on the code exchange and [`revoke_token`], which App Store review requires when an account is deleted. |
//!
//! # Revoking on account deletion
//!
//! Apple hands out the refresh token [`revoke_token`] needs only in exchange
//! for the authorization code, and the code is only exchanged when the signing
//! key is configured **at sign-in**. An account that signed in while the key
//! was missing has no refresh token, so it cannot be revoked when it is
//! deleted; it gets one the next time it signs in with Apple after the key is
//! set. Configure the key before the first real sign-in. [`apple_router`] logs
//! a warning at startup (variable names only, never a value) when Sign in with
//! Apple is configured without a complete, readable key.

mod component;

#[cfg(all(
    feature = "apple-desktop",
    not(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))
))]
mod desktop;

#[cfg(feature = "server")]
mod server;

#[cfg(feature = "server")]
mod tokens;

use serde::{Deserialize, Serialize};

pub use component::{AppleSignIn, AppleSignInProps};

#[cfg(test)]
mod tests {
    #[test]
    fn the_code_is_read_from_the_return_link_and_nothing_else() {
        use super::handoff_code;
        assert_eq!(
            handoff_code("https://a.example/open?g3_apple_handoff=Ab12"),
            Some("Ab12")
        );
        assert_eq!(
            handoff_code("https://a.example/open?x=1&g3_apple_handoff=Ab12#f"),
            Some("Ab12")
        );
        for link in [
            "https://a.example/open",
            "https://a.example/open?g3_apple_handoff=",
            "https://a.example/open?g3_apple_handoff=a%20b",
            "https://a.example/open?other=Ab12",
        ] {
            assert_eq!(handoff_code(link), None, "{link}");
        }
    }
}

#[cfg(feature = "server")]
pub use server::{
    AppleAccount, AppleAccounts, AppleConfig, AppleIdentity, apple_router, revoke_token,
};

/// Where the button asks for a challenge. Public: it runs before there is a
/// session.
pub const APPLE_PREPARE_PATH: &str = "/api/v1/apple_signin_prepare";

/// Where the Android flow's Custom Tab starts: it sets the `apple_state` cookie
/// for a handoff challenge and redirects to Apple. Public: the browser has no
/// session.
pub const APPLE_START_PATH: &str = "/api/v1/apple_signin_start";

/// Where the Android app exchanges the code its return link carries, with its
/// handoff secret, for the session. Public: it is how the app signs in.
pub const APPLE_HANDOFF_PATH: &str = "/api/v1/apple_signin_handoff";

/// The query parameter of the return link that carries the one-time code.
pub const APPLE_HANDOFF_PARAM: &str = "g3_apple_handoff";

/// Where Apple, and the native flow, post the signed result. Public: the
/// request is how a visitor becomes signed in.
pub const APPLE_CALLBACK_PATH: &str = "/api/v1/apple_signin_callback";

/// What [`APPLE_PREPARE_PATH`] is asked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplePrepare {
    /// Whether the iOS sheet, not Apple's web page, will use the challenge.
    #[serde(default)]
    pub native: bool,
    /// Where the visitor was headed before signing in, handed back to
    /// [`AppleAccounts::destination`] when the attempt finishes. Opaque to
    /// g3-auth, and the client's word: validate it there.
    #[serde(default)]
    pub return_to: Option<String>,
    /// Whether Apple's web page will sign in for an app that is not the
    /// browser (Android's Custom Tab), so the server hands the result back
    /// through [`APPLE_HANDOFF_PATH`] instead of a browser session. Not with
    /// `native`.
    #[serde(default)]
    pub handoff: bool,
    /// For a handoff from a desktop app: the port of the app's one-request
    /// listener on `127.0.0.1`, which the server's page then redirects to
    /// (`http://127.0.0.1:<port>/?g3_apple_handoff=<code>`) instead of the App
    /// Link. Only with `handoff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loopback_port: Option<u16>,
}

/// What an app needs to sign in through Apple's web page and come back: see
/// the [module](self) docs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleHandoff {
    /// Where the browser starts: [`APPLE_START_PATH`] on the public origin.
    pub start_url: String,
    /// The App Link the server's page returns to, without a query.
    pub return_url: String,
    /// Sent with the returned code to [`APPLE_HANDOFF_PATH`]. Keep it in
    /// memory; it never goes to the browser.
    pub secret: String,
}

/// What [`APPLE_HANDOFF_PATH`] is posted, as a form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleHandoffRedeem {
    /// The one-time code from the return link's [`APPLE_HANDOFF_PARAM`].
    pub code: String,
    /// [`AppleHandoff::secret`].
    pub secret: String,
}

/// The one-time code in a return link, if it has one.
pub fn handoff_code(link: &str) -> Option<&str> {
    let query = link.split_once('?')?.1;
    let query = query.split_once('#').map_or(query, |(query, _)| query);
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == APPLE_HANDOFF_PARAM)
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The single-use challenge the button signs in with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleChallenge {
    /// The web Services ID (the `clientId` of Apple's script).
    pub services_id: String,
    /// The return URL registered with Apple; empty for a native sign-in.
    pub redirect_uri: String,
    /// Echoed back by Apple; also the value of the `apple_state` cookie.
    pub state: String,
    /// Echoed back inside the identity token.
    pub nonce: String,
    /// For a [`handoff`](ApplePrepare::handoff) challenge, how the app starts
    /// the browser and gets the session back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<AppleHandoff>,
}

/// What a native sign-in answers: where the server would have redirected the
/// browser. A web sign-in never sees this, the browser follows the redirect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppleSignedIn {
    /// The path to show next: [`AppleConfig`]'s signed-in path, or its
    /// new-account path the first time.
    pub destination: String,
    /// Whether this sign-in created the account.
    pub is_new: bool,
}

/// The Apple Services ID, if one is configured. Compiled into the client
/// (`option_env!`, so it has to be in the environment of `dx build`, not just a
/// `.env` file) and read from the environment at run time on the server.
pub fn services_id() -> Option<&'static str> {
    const BUILT_IN: Option<&str> = option_env!("APPLE_SERVICES_ID");
    BUILT_IN.filter(|id| !id.trim().is_empty())
}
