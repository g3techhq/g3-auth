use dioxus::prelude::*;
use g3_ui::{Button, ButtonExpand, ButtonFill, Color, Text, TextVariant};

use super::GoogleSignedIn;

/// Google's own sign-in button, drawn by Google's script into this element.
const CONTAINER_ID: &str = "g3-google-signin";

/// Renders Google's button into the container, loading the script once. In
/// redirect mode Google posts the signed token straight to the callback and
/// the browser follows the server's redirect, so nothing here sees the
/// result. Not `ux_mode: "popup"` and not `prompt()` (One Tap): those need a
/// handler in the page, and the redirect is what the server router expects.
///
/// Google's post is cross-site, so the session cookie does not reach the
/// callback. The prepare request, same-site, tells the server who is signed
/// in (a guest keeps their account) or clears what an earlier visitor left,
/// and answers with the single-use nonce Google signs into the token. The
/// nonce lasts an hour, so a page left open asks for a fresh one (and draws
/// the button again) every 45 minutes. A server without nonces answers 204,
/// and the button is drawn without one.
const RENDER_SCRIPT: &str = r#"
(() => {
    const container = document.getElementById("g3-google-signin");
    if (!container || container.dataset.rendered) return;
    container.dataset.rendered = "pending";

    const prepare = () => fetch("/api/v1/google_signin_prepare", { method: "POST" })
        .then((response) => (response.status === 200 ? response.json() : {}))
        .catch((error) => {
            console.error("[g3-auth] Could not prepare Google sign-in", error);
            return {};
        });
    let prepared = prepare();

    const draw = async () => {
        if (!window.google?.accounts?.id) {
            console.error("[g3-auth] Google Identity Services did not initialize");
            delete container.dataset.rendered;
            return;
        }
        const clientId = container.dataset.clientId;
        if (!clientId) {
            console.error("[g3-auth] Google OAuth client ID is not configured");
            delete container.dataset.rendered;
            return;
        }
        const { nonce } = (await prepared) || {};
        const loginUri = new URL("/api/v1/google_signin_callback", window.location.origin);
        if (container.dataset.returnTo) {
            loginUri.searchParams.set("return_to", container.dataset.returnTo);
        }
        const config = {
            client_id: clientId,
            ux_mode: "redirect",
            login_uri: loginUri.href,
        };
        if (typeof nonce === "string" && nonce) {
            config.nonce = nonce;
        }
        google.accounts.id.initialize(config);
        // The button matches the page: the app's color-scheme where it names
        // one, otherwise the system's. g3-ui's AppWrapper sets the app's
        // scheme on the root element; the wrappers around the button (ours,
        // and any an app adds) pin theirs to light, so they cannot tell.
        const scheme = getComputedStyle(document.documentElement).colorScheme || "";
        const dark = scheme.includes("dark")
            && (!scheme.includes("light") || matchMedia("(prefers-color-scheme: dark)").matches);
        google.accounts.id.renderButton(container, {
            type: "standard",
            theme: dark ? "filled_black" : "outline",
            size: "large",
            text: "signin_with",
            shape: "rectangular",
            logo_alignment: "left",
            width: Math.floor(container.getBoundingClientRect().width),
        });
        container.dataset.rendered = "true";
    };

    // Before the nonce's hour is up, while the button is on the page.
    const refresh = setInterval(() => {
        if (!container.isConnected) {
            clearInterval(refresh);
            return;
        }
        prepared = prepare();
        draw();
    }, 45 * 60 * 1000);

    if (window.google?.accounts?.id) {
        draw();
        return;
    }
    let script = document.getElementById("google-identity-services");
    if (!script) {
        script = document.createElement("script");
        script.id = "google-identity-services";
        script.src = "https://accounts.google.com/gsi/client";
        script.async = true;
        script.defer = true;
        document.head.appendChild(script);
    }
    script.addEventListener("load", draw, { once: true });
    script.addEventListener(
        "error",
        () => {
            console.error("[g3-auth] Failed to load Google Identity Services");
            delete container.dataset.rendered;
        },
        { once: true },
    );
})();
"#;

/// Android signs in through the system's Credential Manager, iOS in the
/// system's authentication browser (`ASWebAuthenticationSession`). Google's web
/// button needs a page origin Google has registered, and the WebViews' are
/// not registrable (Android's is `https://dioxus.index.html`); Google also
/// refuses sign-in inside an embedded WebView. Neither app hydrates server
/// HTML, so they may render a different tree.
const NATIVE: bool = cfg!(any(target_os = "android", target_os = "ios"));

/// A desktop app signs in in the system browser, with Google's desktop client
/// and a loopback redirect: Dioxus Native runs no script for Google's button,
/// and Google refuses the desktop web view. Like the phones, a desktop app
/// hydrates no server HTML.
const DESKTOP: bool = cfg!(all(
    feature = "google-desktop",
    not(any(
        target_arch = "wasm32",
        target_os = "android",
        target_os = "ios"
    ))
));

/// Whether Google's own web button is drawn: not in an app's WebView.
const WEB_BUTTON: bool = !NATIVE && !DESKTOP;

/// Google's "G" in its own colors, which its branding requires on a sign-in
/// button. The web button draws its own; the native and unconfigured buttons
/// are ours.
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

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(feature = "google-desktop", not(target_arch = "wasm32"))
))]
/// Fullstack's own client, created here if no server function has run yet:
/// its cookie jar is where the session the callback starts is kept.
fn request_client() -> &'static reqwest_v013::Client {
    dioxus::fullstack::GLOBAL_REQUEST_CLIENT
        .get_or_init(dioxus::fullstack::ClientRequest::new_reqwest_client)
}

/// Asks the server for the single-use nonce the ID token is to carry, as the
/// web button does. `None` on any failure (an older server answering `204`, no
/// `google_nonce` table, no network): the sign-in then goes ahead without a
/// nonce, which the server accepts unless it requires one.
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(feature = "google-desktop", not(target_arch = "wasm32"))
))]
async fn prepare_nonce() -> Option<String> {
    let client = request_client();
    let response = client
        .post(format!(
            "{}{}",
            dioxus::fullstack::get_server_url(),
            super::GOOGLE_PREPARE_PATH
        ))
        .header("accept", "application/json")
        .send()
        .await
        .ok()?;
    if response.status().as_u16() != 200 {
        return None;
    }
    let body = response.text().await.ok()?;
    serde_json::from_str::<super::GooglePrepared>(&body)
        .ok()?
        .nonce
        .filter(|nonce| !nonce.is_empty())
}

/// Asks the system for a Google ID token and waits for the answer, the same
/// start-and-poll the native plugin documents. With a `nonce`, Google signs it
/// into the token, so the server can refuse a replay. `client_id` is the web
/// client on Android and the iOS client on iOS.
#[cfg(any(target_os = "android", target_os = "ios"))]
async fn native_credential(
    plugins: &mut g3_native_plugins::NativePlugins,
    client_id: &str,
    nonce: Option<&str>,
) -> Result<String, String> {
    match nonce {
        Some(nonce) => plugins
            .auth
            .write()
            .start_google_auth_with_nonce(client_id, nonce)?,
        None => plugins.auth.write().start_google_auth(client_id)?,
    }

    let start = std::time::Instant::now();
    // Longer on iOS, where the user may type a password and a code in the
    // browser; the server's nonce lasts an hour.
    let timeout = std::time::Duration::from_secs(if cfg!(target_os = "ios") { 600 } else { 120 });
    loop {
        if start.elapsed() >= timeout {
            return Err("Google sign-in timed out.".to_string());
        }
        if !plugins.auth.write().is_auth_awaiting() {
            // No token when the user backs out, or when the client id is not
            // registered for this app (an Android client for this package and
            // signing key, or an iOS client); the plugin cannot tell them
            // apart.
            return plugins.auth.write().poll_auth_result()?.ok_or_else(|| {
                "Google sign-in was cancelled, or this app is not registered with Google."
                    .to_string()
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

/// Posts the token to the callback the web button uses, which checks it and
/// starts the session. Asking for JSON gets the destination back instead of a
/// redirect to a whole page.
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(feature = "google-desktop", not(target_arch = "wasm32"))
))]
async fn post_credential(
    credential: String,
    return_to: Option<String>,
) -> Result<GoogleSignedIn, String> {
    let client = request_client();
    let response = client
        .post(format!(
            "{}{}",
            dioxus::fullstack::get_server_url(),
            super::GOOGLE_CALLBACK_PATH
        ))
        .header("accept", "application/json")
        .query(&[("return_to", return_to)])
        .form(&super::GoogleCallback { credential })
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err("Google sign-in could not be completed.".to_string());
    }
    let body = response.text().await.map_err(|error| error.to_string())?;
    serde_json::from_str(&body).map_err(|error| error.to_string())
}

/// "Sign in with Google", on every platform. Put it where the button goes.
///
/// - **Web:** Google's own button; the browser is redirected by the server
///   once the token is checked, so there is nothing to handle.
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
    /// The **desktop** OAuth client id, which a desktop app signs in with in
    /// the system browser (`google-desktop`). Defaults to
    /// `GOOGLE_DESKTOP_CLIENT_ID` as it was at build time
    /// ([`desktop_client_id`](super::desktop_client_id)). Unused elsewhere;
    /// the server must accept it too
    /// ([`GoogleConfig::desktop_client_id`](super::GoogleConfig)).
    desktop_client_id: Option<String>,
    /// Called after a native sign-in with the path to show next. Defaults to
    /// navigating there. Never called on the web, where the browser follows
    /// the server's redirect instead.
    on_signed_in: Option<EventHandler<GoogleSignedIn>>,
    /// Where the visitor was headed, passed to
    /// [`GoogleAccounts::destination`](super::GoogleAccounts::destination) when
    /// the sign-in finishes. It travels in the callback's query string.
    return_to: Option<String>,
    /// Button text. Defaults to "Sign in with Google".
    label: Option<String>,
    /// Disable the button, for another sign-in in progress.
    disabled: Option<bool>,
) -> Element {
    let client_id = client_id.or_else(|| super::client_id().map(str::to_owned));
    // The client the native flow signs in with: the web client on Android
    // (Credential Manager checks it against the Android client), the iOS
    // client on iOS.
    let native_client_id = if cfg!(target_os = "ios") {
        ios_client_id
            .or_else(|| super::ios_client_id().map(str::to_owned))
            .filter(|id| !id.trim().is_empty())
    } else {
        client_id.clone()
    };
    let desktop_client_id = desktop_client_id
        .or_else(|| super::desktop_client_id().map(str::to_owned))
        .filter(|id| !id.trim().is_empty());
    let label = label.unwrap_or_else(|| "Sign in with Google".to_string());
    let disabled = disabled.unwrap_or(false);

    let mut error = use_signal(|| None::<String>);
    let mut pending = use_signal(|| false);

    #[cfg(any(target_os = "android", target_os = "ios"))]
    let plugins = use_context::<g3_native_plugins::NativePlugins>();

    // Runs after render, on the client only, so the server and the first
    // client render agree on the markup.
    use_effect(move || {
        if WEB_BUTTON {
            let _ = document::eval(RENDER_SCRIPT);
        }
    });

    let configured = if NATIVE {
        native_client_id.is_some()
    } else if DESKTOP {
        desktop_client_id.is_some()
    } else {
        client_id.is_some()
    };
    let web_return_to = return_to.clone();
    let on_click = move |_| {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let Some(client_id) = native_client_id.clone() else {
                return;
            };
            pending.set(true);
            error.set(None);
            let mut plugins = plugins;
            let return_to = return_to.clone();
            spawn(async move {
                let result = async {
                    let nonce = prepare_nonce().await;
                    let credential =
                        native_credential(&mut plugins, &client_id, nonce.as_deref()).await?;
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
        }

        #[cfg(all(
            feature = "google-desktop",
            not(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))
        ))]
        {
            let Some(client_id) = desktop_client_id.clone() else {
                return;
            };
            pending.set(true);
            error.set(None);
            let return_to = return_to.clone();
            spawn(async move {
                let result = async {
                    let nonce = prepare_nonce().await;
                    let credential = super::desktop::sign_in(
                        &client_id,
                        super::desktop_client_secret(),
                        nonce.as_deref(),
                    )
                    .await?;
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
        }

        #[cfg(not(any(
            target_os = "android",
            target_os = "ios",
            all(feature = "google-desktop", not(target_arch = "wasm32"))
        )))]
        let _ = (
            &native_client_id,
            &desktop_client_id,
            &on_signed_in,
            &mut error,
            &mut pending,
            &return_to,
        );
    };

    rsx! {
        if WEB_BUTTON && let Some(client_id) = client_id.as_deref() {
            // Google draws its button in an iframe for a light page. Under a
            // dark color-scheme the browser gives an iframe whose scheme
            // differs from its parent's an opaque white canvas, which shows
            // as a white slab wider than the button. Matching it keeps the
            // canvas transparent.
            div { class: "w-full", style: "color-scheme: light",
                div {
                    id: CONTAINER_ID,
                    class: "w-full min-h-10",
                    "data-client-id": client_id,
                    "data-return-to": web_return_to.clone().unwrap_or_default(),
                }
            }
        } else {
            Button {
                fill: ButtonFill::Outline,
                color: Color::Neutral,
                expand: ButtonExpand::Block,
                disabled: !(NATIVE || DESKTOP) || !configured || disabled || pending(),
                start: google_logo(),
                onclick: on_click,
                "{label}"
            }
        }
        if let Some(message) = error() {
            Text { variant: TextVariant::Caption, color: Color::Danger, "{message}" }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn google_sign_in_uses_the_supported_rendered_button_flow() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        let implementation = source
            .split("#[cfg(test)]")
            .next()
            .expect("test module must follow the implementation");

        assert!(implementation.contains("google.accounts.id.renderButton(container"));
        assert!(implementation.contains("ux_mode: \"redirect\""));
        assert!(implementation.contains("window.location.origin"));
        assert!(!implementation.contains("google.accounts.id.prompt()"));
        assert!(!implementation.contains("g_id_onload"));
        assert!(!implementation.contains("g_id_signin"));
    }

    #[test]
    fn the_web_button_records_who_is_signed_in_before_google_posts_back() {
        assert!(super::RENDER_SCRIPT.contains(&format!(
            "fetch(\"{}\", {{ method: \"POST\" }})",
            super::super::GOOGLE_PREPARE_PATH
        )));
    }

    #[test]
    fn the_web_button_hands_google_the_servers_nonce() {
        let script = super::RENDER_SCRIPT;
        assert!(script.contains("const { nonce } = (await prepared) || {};"));
        assert!(script.contains("config.nonce = nonce;"));
        assert!(script.contains("google.accounts.id.initialize(config);"));
        // A server without nonces answers 204, which has no JSON to read.
        assert!(script.contains("response.status === 200 ? response.json() : {}"));
        // A fresh nonce before the server's hour runs out.
        assert!(script.contains("45 * 60 * 1000"));
    }

    #[test]
    fn the_web_button_frame_stays_transparent_on_a_dark_page() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        assert!(source.contains("div { class: \"w-full\", style: \"color-scheme: light\","));
        assert!(source.contains("theme: dark ? \"filled_black\" : \"outline\""));
    }

    #[test]
    fn android_signs_in_with_google_through_the_native_plugin() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        // The web button's origin on Android is `https://dioxus.index.html`,
        // which Google rejects; the system credential flow has no origin.
        assert!(source.contains(
            "const NATIVE: bool = cfg!(any(target_os = \"android\", target_os = \"ios\"))"
        ));
        // Neither app WebView can use Google's web button.
        assert!(source.contains("const WEB_BUTTON: bool = !NATIVE && !DESKTOP;"));
        assert!(source.contains("start_google_auth(client_id)"));
        // A nonce from the prepare request when the server issues one, and
        // the plain start (no nonce) when it does not.
        assert!(source.contains("start_google_auth_with_nonce(client_id, nonce)"));
        assert!(source.contains("let nonce = prepare_nonce().await;"));
        assert!(source.contains("if response.status().as_u16() != 200 {\n        return None;"));
        assert!(source.contains("super::GOOGLE_CALLBACK_PATH"));
        assert!(
            source.contains("if WEB_BUTTON {\n            let _ = document::eval(RENDER_SCRIPT);")
        );
    }

    #[test]
    fn ios_signs_in_with_google_through_its_own_client() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        // The iOS client, never the web one, which has no redirect an app
        // can catch.
        assert!(source.contains("let native_client_id = if cfg!(target_os = \"ios\") {"));
        assert!(source.contains(".or_else(|| super::ios_client_id().map(str::to_owned))"));
        // The nonce, the token and the callback are Android's.
        let shared = "#[cfg(any(\n    target_os = \"android\",\n    target_os = \"ios\",\n    \
                      all(feature = \"google-desktop\", not(target_arch = \"wasm32\"))\n))]\n";
        assert!(source.contains(&format!("{shared}async fn prepare_nonce()")));
        assert!(source.contains(&format!("{shared}async fn post_credential(")));
    }

    #[test]
    fn a_desktop_app_signs_in_in_the_system_browser() {
        let source = include_str!("component.rs").replace("\r\n", "\n");
        // Its own client, the server's nonce, and the phones' callback.
        assert!(source.contains(".or_else(|| super::desktop_client_id().map(str::to_owned))"));
        assert!(source.contains("let credential = super::desktop::sign_in("));
        assert!(source.contains("super::desktop_client_secret(),"));
        // Not Google's web button, which needs a page origin and a script.
        assert!(source.contains("const WEB_BUTTON: bool = !NATIVE && !DESKTOP;"));
    }
}
