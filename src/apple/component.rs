use dioxus::prelude::*;

use super::AppleSignedIn;
use crate::provider_button::ProviderButton;

/// Asks for a challenge, stores its `state` in the cookie the callback checks
/// (the callback is a cross-site post, so the cookie must be `SameSite=None`),
/// then hands the page to Apple. In redirect mode Apple posts the result
/// straight to the callback and the browser follows the server's redirect, so
/// nothing here sees it. Unused in the apps: iOS has the native sheet and
/// Android the Custom Tab.
#[cfg(any(not(any(target_os = "ios", target_os = "android")), test))]
const WEB_SCRIPT: &str = r#"
try {
    const response = await fetch("/api/v1/apple_signin_prepare", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ native: false, return_to: __RETURN_TO__ }),
    });
    if (!response.ok) {
        throw new Error("The server answered " + response.status);
    }
    const challenge = await response.json();
    document.cookie = "apple_state=" + challenge.state + "; Max-Age=600; Path=/; Secure; SameSite=None";
    if (!window.AppleID) {
        await new Promise((resolve, reject) => {
            const script = document.createElement("script");
            script.src = "https://appleid.cdn-apple.com/appleauth/static/jsapi/appleid/1/en_US/appleid.auth.js";
            script.onload = resolve;
            script.onerror = () => reject(new Error("Apple's script did not load"));
            document.head.appendChild(script);
        });
    }
    AppleID.auth.init({
        clientId: challenge.services_id,
        scope: "name email",
        redirectURI: challenge.redirect_uri,
        state: challenge.state,
        nonce: challenge.nonce,
        usePopup: false,
    });
    await AppleID.auth.signIn();
    return true;
} catch (error) {
    console.error("[g3-auth] Sign in with Apple could not start", error);
    return false;
}
"#;

/// The script with the visitor's `return_to` (JSON-encoded, so it is a string
/// literal and nothing else) in place.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn web_script(return_to: Option<&str>) -> String {
    WEB_SCRIPT.replace("__RETURN_TO__", &serde_json::json!(return_to).to_string())
}

/// Apple's mark, in the button's text color as their guidelines allow.
fn apple_logo() -> Element {
    rsx! {
        svg {
            xmlns: "http://www.w3.org/2000/svg",
            view_box: "0 0 814 1000",
            width: "16",
            height: "18",
            fill: "currentColor",
            "aria-hidden": "true",
            path { d: "M788 341c-6 5-111 64-111 195 0 152 133 206 137 207-1 3-21 74-70 146-44 63-90 126-160 126s-88-41-169-41c-79 0-107 42-171 42s-109-58-160-130C58 782 0 654 0 532c0-196 127-300 253-300 67 0 123 44 165 44 40 0 102-47 178-47 29 0 133 3 192 112zM555 164c32-37 54-89 54-140 0-7-1-14-2-20-51 2-112 34-149 77-29 33-56 85-56 137 0 8 1 16 2 18 3 1 9 1 14 1 46 0 104-31 137-73z" }
        }
    }
}

/// Asks the server for a challenge: the iOS sheet's, or with `handoff` the
/// Android browser flow's.
#[cfg(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))]
async fn prepare(request: super::ApplePrepare) -> Result<super::AppleChallenge, String> {
    let request = serde_json::to_value(&request).map_err(|error| error.to_string())?;
    let answer = crate::app_signin::server_post(
        super::APPLE_PREPARE_PATH.to_string(),
        Vec::new(),
        crate::app_signin::Body::Json(request),
    )
    .await
    .map_err(|error| error.to_string())?;
    if !(200..300).contains(&answer.status) {
        return Err(format!(
            "Sign in with Apple is not available ({}).",
            answer.status
        ));
    }
    serde_json::from_str(&answer.body).map_err(|error| error.to_string())
}

/// Posts what the phone returned to `path`, which checks it and starts the
/// session, answering where the server would have sent the browser.
#[cfg(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))]
async fn finish(path: &str, form: Vec<(String, String)>) -> Result<AppleSignedIn, String> {
    let answer = crate::app_signin::server_post(
        path.to_string(),
        Vec::new(),
        crate::app_signin::Body::Form(form),
    )
    .await
    .map_err(|error| error.to_string())?;
    if !(200..300).contains(&answer.status) {
        return Err("Sign in with Apple could not be completed.".to_string());
    }
    serde_json::from_str(&answer.body).map_err(|error| error.to_string())
}

/// The client for the iOS sheet: ask the server for a challenge, show the
/// sheet, post what it returns.
#[cfg(any(target_os = "ios", target_arch = "wasm32"))]
async fn native_sign_in(
    auth: g3_native_plugins::Auth,
    return_to: Option<String>,
) -> Result<AppleSignedIn, String> {
    let challenge = prepare(super::ApplePrepare {
        native: true,
        return_to,
        handoff: false,
    })
    .await?;

    let credential = crate::app_signin::await_credential(
        auth.sign_in_with_apple(&challenge.state, &challenge.nonce),
        120,
        "Sign in with Apple timed out.",
        "Sign in with Apple was cancelled.",
    )
    .await?;

    finish(
        super::APPLE_CALLBACK_PATH,
        vec![("credential".to_string(), credential)],
    )
    .await
}

/// The client for Android, which has no Apple account to ask: ask the server
/// for a handoff challenge, sign in on Apple's page in a Custom Tab, and
/// collect the session with the code the return link brings and the secret
/// that never left the app. See the [module](super) docs.
#[cfg(any(target_os = "android", target_arch = "wasm32"))]
async fn browser_sign_in(
    auth: g3_native_plugins::Auth,
    return_to: Option<String>,
) -> Result<AppleSignedIn, String> {
    let challenge = prepare(super::ApplePrepare {
        native: false,
        return_to,
        handoff: true,
    })
    .await?;
    // A server from before the handoff answers a web challenge instead.
    let handoff = challenge
        .handoff
        .ok_or_else(|| "This server cannot sign in with Apple on Android yet.".to_string())?;

    // The challenge lasts ten minutes.
    let link = crate::app_signin::await_credential(
        auth.sign_in_with_apple_in_browser(&handoff.start_url, &handoff.return_url),
        600,
        "Sign in with Apple timed out.",
        "Sign in with Apple was cancelled.",
    )
    .await?;
    let code = super::handoff_code(&link)
        .ok_or_else(|| "Sign in with Apple returned no sign-in.".to_string())?
        .to_owned();

    let redeem = super::AppleHandoffRedeem {
        code,
        secret: handoff.secret,
    };
    finish(
        super::APPLE_HANDOFF_PATH,
        vec![
            ("code".to_string(), redeem.code),
            ("secret".to_string(), redeem.secret),
        ],
    )
    .await
}

/// "Sign in with Apple", on the web, iOS and Android. Put it where the button
/// goes.
///
/// - **Web:** the button starts Apple's redirect flow; the browser is
///   redirected by the server once the token is checked, so there is nothing
///   to handle.
/// - **iOS:** the system sheet, then `on_signed_in` is called with where the
///   server would have sent the browser (it navigates there by default).
/// - **Android:** Apple's web sign-in in a Custom Tab; the server's page sends
///   the app back with its App Link (`<origin>/open`, which the app must claim
///   and Android verify), then as on iOS.
/// - **No Services ID configured**, or a platform with no flow: a disabled
///   button, so the screen keeps its shape.
///
/// The server half is [`apple_router`](super::apple_router).
#[component]
pub fn AppleSignIn(
    /// The web Services ID. Defaults to `APPLE_SERVICES_ID` as it was when
    /// g3-auth was built ([`services_id`](super::services_id)); pass the app's
    /// own when a build script, not the environment, supplies it.
    services_id: Option<String>,
    /// Called after a native sign-in with the path to show next. Defaults to
    /// navigating there. Never called on the web.
    on_signed_in: Option<EventHandler<AppleSignedIn>>,
    /// Where the visitor was headed, passed to
    /// [`AppleAccounts::destination`](super::AppleAccounts::destination) when the
    /// attempt finishes. The server keeps it for ten minutes.
    return_to: Option<String>,
    /// Button text. Defaults to "Sign in with Apple".
    label: Option<String>,
    /// Disable the button, for another sign-in in progress.
    disabled: Option<bool>,
) -> Element {
    let label = label.unwrap_or_else(|| "Sign in with Apple".to_string());
    let disabled = disabled.unwrap_or(false);

    let mut error = use_signal(|| None::<String>);
    let mut pending = use_signal(|| false);

    let phone = crate::app_signin::phone();

    // An image built without the id can still have the variable, empty.
    let configured =
        services_id.is_some_and(|id| !id.trim().is_empty()) || super::services_id().is_some();
    let on_click = move |_| {
        error.set(None);

        // The phone's own flow, native or hosted: the iOS sheet, or Apple's
        // page in a Custom Tab on Android.
        #[cfg(any(target_os = "ios", target_os = "android", target_arch = "wasm32"))]
        if let Some(phone) = phone {
            // A hosted page's handle asks its host to run the flow.
            let auth = g3_native_plugins::Auth::new();
            pending.set(true);
            let return_to = return_to.clone();
            spawn(async move {
                use crate::app_signin::Phone;
                let result = match phone {
                    #[cfg(any(target_os = "ios", target_arch = "wasm32"))]
                    Phone::Ios => native_sign_in(auth, return_to).await,
                    #[cfg(any(target_os = "android", target_arch = "wasm32"))]
                    Phone::Android => browser_sign_in(auth, return_to).await,
                    #[allow(unreachable_patterns, reason = "A phone has only its own flow.")]
                    _ => Err("Sign in with Apple is not available here.".to_string()),
                };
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
            let _ = (&on_signed_in, &phone);
            let script = web_script(return_to.as_deref());
            pending.set(true);
            spawn(async move {
                let started = crate::provider_button::start_web_flow(
                    &script,
                    "Sign in with Apple isn't available right now.",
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
            logo: apple_logo(),
            label,
            disabled: !configured || disabled || pending(),
            error: error(),
            onclick: on_click,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_web_script_keeps_the_state_cookie_the_callback_checks() {
        // The server rejects a browser post without this exact cookie.
        assert!(super::WEB_SCRIPT.contains("apple_state="));
        assert!(super::WEB_SCRIPT.contains("SameSite=None"));
        assert!(super::WEB_SCRIPT.contains("usePopup: false"));
        assert!(super::WEB_SCRIPT.contains(super::super::APPLE_PREPARE_PATH));
    }

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    #[test]
    fn return_to_reaches_the_script_as_a_json_string_and_nothing_else() {
        let script = super::web_script(Some(r#"/g"; alert(1); "#));
        assert!(script.contains(r#"return_to: "/g\"; alert(1); ""#));
        assert!(!script.contains("__RETURN_TO__"));
        assert!(super::web_script(None).contains("return_to: null"));
    }

    #[test]
    fn android_signs_in_through_the_browser_and_collects_the_handoff() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        // A handoff challenge, the Custom Tab, then the code and the secret.
        assert!(source.contains("native: false,\n        return_to,\n        handoff: true,"));
        assert!(source.contains(
            "auth.sign_in_with_apple_in_browser(&handoff.start_url, &handoff.return_url),"
        ));
        assert!(source.contains("super::handoff_code(&link)"));
        assert!(source.contains("super::APPLE_HANDOFF_PATH"));
        assert!(source.contains("secret: handoff.secret,"));
        // Never Apple's web script in the app's WebView.
        assert!(source.contains(
            "#[cfg(not(any(target_os = \"ios\", target_os = \"android\")))]\nfn web_script"
        ));
    }
}
