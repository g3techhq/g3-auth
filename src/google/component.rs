use dioxus::prelude::*;

use super::GoogleSignedIn;
use crate::provider_button::ProviderButton;

/// Hands the page to Google's sign-in, which posts the signed token straight
/// to the callback; the browser then follows the server's redirect, so nothing
/// here sees the result. Google's own rendered button does the same behind a
/// script of Google's, which chose the button's language from the visitor's
/// IP address and its look from a few presets, and which content blockers
/// stop.
///
/// Google's post is cross-site, so the session cookie does not reach the
/// callback. The prepare request, same-site, tells the server who is signed
/// in (a guest keeps their account) or clears what an earlier visitor left,
/// and answers with the single-use nonce Google signs into the token.
///
/// `state` comes back with the post, and has to equal the cookie: that ties the
/// post to this browser. Google takes only the exact redirect address it was
/// told of, so where the visitor was headed travels in `state` too, after the
/// random part.
#[cfg(any(not(any(target_os = "ios", target_os = "android")), test))]
const WEB_SCRIPT: &str = r#"
try {
    const callback = "/api/v1/google_signin_callback";
    const response = await fetch("/api/v1/google_signin_prepare", { method: "POST" });
    const nonce = response.status === 200 ? (await response.json()).nonce : null;
    if (!nonce) {
        throw new Error("The server issued no nonce (" + response.status + "). Is GOOGLE_SCHEMA loaded?");
    }
    const random = crypto.getRandomValues(new Uint8Array(24));
    const state = Array.from(random, (byte) => byte.toString(16).padStart(2, "0")).join("")
        + "." + encodeURIComponent(__RETURN_TO__ ?? "");
    document.cookie = "google_state=" + state + "; Max-Age=3600; Path=" + callback + "; Secure; SameSite=None";
    const google = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    google.search = new URLSearchParams({
        client_id: __CLIENT_ID__,
        redirect_uri: new URL(callback, window.location.origin).href,
        response_type: "id_token",
        response_mode: "form_post",
        scope: "openid email profile",
        prompt: "select_account",
        hl: navigator.language,
        nonce,
        state,
    }).toString();
    window.location.assign(google);
    return true;
} catch (error) {
    console.error("[g3-auth] Sign in with Google could not start", error);
    return false;
}
"#;

/// Reads the code the callback left, and clears it: a reload has nothing to say.
const TAKE_UNFINISHED: &str = r#"
const found = document.cookie.match(/(?:^|; )g3_google_unfinished=([a-z]*)/);
if (found) document.cookie = "g3_google_unfinished=; Max-Age=0; Path=/; Secure; SameSite=Lax";
return found ? found[1] : "";
"#;

/// The script with the client id and the visitor's `return_to` in place, each
/// JSON-encoded, so it is a string literal and nothing else.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn web_script(client_id: &str, return_to: Option<&str>) -> String {
    WEB_SCRIPT
        .replace("__CLIENT_ID__", &serde_json::json!(client_id).to_string())
        .replace("__RETURN_TO__", &serde_json::json!(return_to).to_string())
}

/// Android signs in through the system's Credential Manager, iOS in the
/// system's authentication browser (`ASWebAuthenticationSession`), native or
/// hosted. The web flow needs a page origin Google has registered, and the
/// WebViews' are not registrable (Android's is `https://dioxus.index.html`, a
/// hosted page's `http://127.0.0.1`); Google also refuses sign-in inside an
/// embedded WebView.
fn native() -> bool {
    crate::app_signin::phone().is_some()
}

/// Google's "G" in its own colors, which its branding requires on a sign-in
/// button.
fn google_logo() -> Element {
    rsx! {
        svg {
            xmlns: "http://www.w3.org/2000/svg",
            view_box: "0 0 48 48",
            width: "18",
            height: "18",
            "aria-hidden": "true",
            path { fill: "#EA4335", d: "M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" }
            path { fill: "#4285F4", d: "M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" }
            path { fill: "#FBBC05", d: "M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" }
            path { fill: "#34A853", d: "M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" }
        }
    }
}

/// Asks the server for the single-use nonce the ID token is to carry, as the
/// web button does. `None` on any failure (an older server answering `204`, no
/// `google_nonce` table, no network): the sign-in then goes ahead without a
/// nonce, which the server accepts unless it requires one.
#[cfg(any(target_os = "android", target_os = "ios", target_arch = "wasm32"))]
async fn prepare_nonce() -> Option<String> {
    let answer = crate::app_signin::server_post(
        super::GOOGLE_PREPARE_PATH.to_string(),
        Vec::new(),
        crate::app_signin::Body::Empty,
    )
    .await
    .ok()?;
    if answer.status != 200 {
        return None;
    }
    serde_json::from_str::<super::GooglePrepared>(&answer.body)
        .ok()?
        .nonce
        .filter(|nonce| !nonce.is_empty())
}

/// Asks the system for a Google ID token and waits for the answer. With a
/// `nonce`, Google signs it
/// into the token, so the server can refuse a replay. `client_id` is the web
/// client on Android and the iOS client on iOS.
#[cfg(any(target_os = "android", target_os = "ios", target_arch = "wasm32"))]
async fn native_credential(
    auth: g3_native_plugins::Auth,
    client_id: &str,
    nonce: Option<&str>,
) -> Result<String, String> {
    // Longer on iOS, where the user may type a password and a code in the
    // browser; the server's nonce lasts an hour. No token when the user backs
    // out, or when the client id is not registered for this app (an Android
    // client for this package and signing key, or an iOS client); the plugin
    // cannot tell them apart.
    let ios = crate::app_signin::phone() == Some(crate::app_signin::Phone::Ios);
    let sign_in = async {
        match nonce {
            Some(nonce) => auth.sign_in_with_google_nonce(client_id, nonce).await,
            None => auth.sign_in_with_google(client_id).await,
        }
    };
    crate::app_signin::await_credential(
        sign_in,
        if ios { 600 } else { 120 },
        "Google sign-in timed out.",
        "Google sign-in was cancelled, or this app is not registered with Google.",
    )
    .await
}

/// Posts the token to the callback the web button uses, which checks it and
/// starts the session. Asking for JSON gets the destination back instead of a
/// redirect to a whole page.
#[cfg(any(target_os = "android", target_os = "ios", target_arch = "wasm32"))]
async fn post_credential(
    credential: String,
    return_to: Option<String>,
) -> Result<GoogleSignedIn, String> {
    let query = return_to
        .map(|to| vec![("return_to".to_string(), to)])
        .unwrap_or_default();
    let answer = crate::app_signin::server_post(
        super::GOOGLE_CALLBACK_PATH.to_string(),
        query,
        // The form `super::GoogleCallback` reads.
        crate::app_signin::Body::Form(vec![("credential".to_string(), credential)]),
    )
    .await
    .map_err(|error| error.to_string())?;
    if answer.status == 409 {
        return Err(super::unfinished("email").unwrap_or_default().to_string());
    }
    if !(200..300).contains(&answer.status) {
        return Err("Google sign-in could not be completed.".to_string());
    }
    serde_json::from_str(&answer.body).map_err(|error| error.to_string())
}

/// "Sign in with Google", on every platform. Put it where the button goes.
///
/// - **Web:** Google's redirect flow; the browser is redirected by the server
///   once the token is checked, so there is nothing to handle. The page's
///   `<origin>/api/v1/google_signin_callback` has to be one of the web
///   client's authorized redirect URIs.
/// - **Android:** a button that opens the system account picker, then signs
///   in and calls `on_signed_in` with where the server would have sent the
///   browser.
/// - **iOS:** a button that opens Google's sign-in in the system's
///   authentication browser with the **iOS** client (`ios_client_id`), then
///   the same as Android. Offer [`AppleSignIn`](crate::apple::AppleSignIn)
///   beside it: App Store guideline 4.8.
/// - **No client id configured** for the platform (on iOS, no iOS client id),
///   or a platform with no flow: a disabled button, so the screen keeps its
///   shape.
///
/// The server half is [`google_router`](super::google_router).
#[component]
pub fn GoogleSignIn(
    /// The web OAuth client id. Defaults to `GOOGLE_OAUTH_CLIENT_ID` as it was
    /// at build time ([`client_id`](super::client_id)).
    client_id: Option<String>,
    /// The iOS OAuth client id, which the iOS button signs in with (Google
    /// gives an iOS client a redirect an app can catch; the web client has
    /// none). Defaults to `GOOGLE_IOS_CLIENT_ID` as it was at build time
    /// ([`ios_client_id`](super::ios_client_id)). Unused elsewhere; the server
    /// must accept it too ([`GoogleConfig::ios_client_id`](super::GoogleConfig)).
    ios_client_id: Option<String>,
    /// Called after a native sign-in with the path to show next. Defaults to
    /// navigating there. Never called on the web, where the browser follows
    /// the server's redirect instead.
    on_signed_in: Option<EventHandler<GoogleSignedIn>>,
    /// Where the visitor was headed, passed to
    /// [`GoogleAccounts::destination`](super::GoogleAccounts::destination) when
    /// the sign-in finishes.
    return_to: Option<String>,
    /// Button text. Defaults to "Sign in with Google".
    label: Option<String>,
    /// Disable the button, for another sign-in in progress.
    disabled: Option<bool>,
) -> Element {
    // An image built without the id can still have the variable, empty.
    let client_id = client_id
        .filter(|id| !id.trim().is_empty())
        .or_else(|| super::client_id().map(str::to_owned));
    // The client the native flow signs in with: the web client on Android
    // (Credential Manager checks it against the Android client), the iOS
    // client on iOS.
    let native_client_id = if crate::app_signin::phone() == Some(crate::app_signin::Phone::Ios) {
        ios_client_id
            .or_else(|| super::ios_client_id().map(str::to_owned))
            .filter(|id| !id.trim().is_empty())
    } else {
        client_id.clone()
    };
    let label = label.unwrap_or_else(|| "Sign in with Google".to_string());
    let disabled = disabled.unwrap_or(false);

    let mut error = use_signal(|| None::<String>);
    let mut pending = use_signal(|| false);

    let native = native();

    // Why the server sent the browser back here, once.
    use_effect(move || {
        if native || !cfg!(target_arch = "wasm32") {
            return;
        }
        spawn(async move {
            let code = document::eval(TAKE_UNFINISHED).join::<String>().await;
            if let Some(message) = code.ok().and_then(|code| super::unfinished(&code)) {
                error.set(Some(message.to_string()));
            }
        });
    });

    let configured = if native {
        native_client_id.is_some()
    } else {
        client_id.is_some()
    };
    let on_click = move |_| {
        error.set(None);
        let return_to = return_to.clone();

        // The phone's own flow, native or hosted.
        #[cfg(any(target_os = "android", target_os = "ios", target_arch = "wasm32"))]
        if native {
            let Some(client_id) = native_client_id.clone() else {
                return;
            };
            pending.set(true);
            // A hosted page's handle asks its host to run the flow.
            let auth = g3_native_plugins::Auth::new();
            spawn(async move {
                let result = async {
                    let nonce = prepare_nonce().await;
                    let credential = native_credential(auth, &client_id, nonce.as_deref()).await?;
                    post_credential(credential, return_to).await
                }
                .await;
                match result {
                    Ok(signed_in) => match on_signed_in {
                        Some(handler) => handler.call(signed_in),
                        None => {
                            navigator().push(signed_in.destination);
                        }
                    },
                    Err(message) => error.set(Some(message)),
                }
                pending.set(false);
            });
            #[cfg_attr(
                any(target_os = "ios", target_os = "android"),
                allow(clippy::needless_return, reason = "On wasm the web flow follows.")
            )]
            return;
        }

        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        {
            let _ = (&native_client_id, &on_signed_in);
            let Some(client_id) = client_id.clone() else {
                return;
            };
            pending.set(true);
            spawn(async move {
                let script = web_script(&client_id, return_to.as_deref());
                let started = crate::provider_button::start_web_flow(
                    &script,
                    "Sign in with Google isn't available right now.",
                );
                if let Err(message) = started.await {
                    error.set(Some(message));
                }
                pending.set(false);
            });
        }
    };

    if crate::app_signin::on_a_hosted_desktop() {
        return rsx! {};
    }

    rsx! {
        ProviderButton {
            logo: google_logo(),
            label,
            disabled: !configured || disabled || pending(),
            error: error(),
            onclick: on_click,
        }
    }
}

#[cfg(test)]
mod tests {
    /// A page that waits on Google's script, or draws Google's button, is
    /// back at the mercy of content blockers and of Google's choice of
    /// language.
    #[cfg(feature = "server")]
    #[test]
    fn the_button_reads_the_cookie_the_callback_sets() {
        assert!(super::TAKE_UNFINISHED.contains(crate::google::UNFINISHED_COOKIE));
    }

    #[test]
    fn the_web_button_needs_no_script_of_googles() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        let implementation = source.split("#[cfg(test)]").next().unwrap();
        assert!(!implementation.contains("gsi/client"));
        assert!(!implementation.contains("createElement"));
    }

    #[test]
    fn the_web_flow_asks_for_a_token_posted_to_the_callback() {
        let script = super::WEB_SCRIPT;
        assert!(script.contains(&format!(
            "const callback = \"{}\";",
            super::super::GOOGLE_CALLBACK_PATH
        )));
        assert!(script.contains("response_type: \"id_token\""));
        assert!(script.contains("response_mode: \"form_post\""));
        // Who is signed in is recorded, and the nonce fetched, before leaving.
        let prepared = script
            .find(&format!(
                "fetch(\"{}\", {{ method: \"POST\" }})",
                super::super::GOOGLE_PREPARE_PATH
            ))
            .expect("the prepare request");
        assert!(prepared < script.find("window.location.assign").unwrap());
    }

    #[test]
    fn the_web_flow_keeps_the_state_cookie_the_callback_checks() {
        // The server refuses a browser's post without this exact cookie.
        assert!(super::WEB_SCRIPT.contains("google_state="));
        assert!(super::WEB_SCRIPT.contains("Secure; SameSite=None"));
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    #[test]
    fn what_the_script_is_given_reaches_it_as_strings_and_nothing_else() {
        let script = super::web_script("id\"; alert(1); \"", Some(r#"/g"; alert(2); "#));
        assert!(script.contains(r#"client_id: "id\"; alert(1); \"""#));
        assert!(script.contains(r#"encodeURIComponent("/g\"; alert(2); " ?? "")"#));
        assert!(!script.contains("__RETURN_TO__") && !script.contains("__CLIENT_ID__"));
        assert!(super::web_script("id", None).contains(r#"encodeURIComponent(null ?? "")"#));
    }

    #[test]
    fn android_signs_in_with_google_through_the_native_plugin() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        // The page's origin on Android is `https://dioxus.index.html`,
        // which Google rejects; the system credential flow has no origin.
        // A phone, native or hosted, signs in natively.
        assert!(source.contains("fn native() -> bool {\n    crate::app_signin::phone().is_some()"));
        assert!(source.contains("auth.sign_in_with_google(client_id)"));
        // A nonce from the prepare request when the server issues one, and
        // the plain start (no nonce) when it does not.
        assert!(source.contains("auth.sign_in_with_google_nonce(client_id, nonce)"));
        assert!(source.contains("let nonce = prepare_nonce().await;"));
        assert!(source.contains("if answer.status != 200 {\n        return None;"));
        assert!(source.contains("super::GOOGLE_CALLBACK_PATH"));
    }

    #[test]
    fn ios_signs_in_with_google_through_its_own_client() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        // The iOS client, never the web one, which has no redirect an app
        // can catch.
        assert!(source.contains(
            "let native_client_id = if crate::app_signin::phone() == Some(crate::app_signin::Phone::Ios) {"
        ));
        assert!(source.contains(".or_else(|| super::ios_client_id().map(str::to_owned))"));
        // The nonce and the callback are the phones', native or hosted.
        assert!(source.contains(
            "#[cfg(any(target_os = \"android\", target_os = \"ios\", target_arch = \"wasm32\"))]\nasync fn prepare_nonce()"
        ));
        assert!(source.contains(
            "#[cfg(any(target_os = \"android\", target_os = \"ios\", target_arch = \"wasm32\"))]\nasync fn post_credential("
        ));
    }
}
