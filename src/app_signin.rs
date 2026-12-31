//! What Google's and Apple's app sign-in flows share: which phone the app is
//! on, and the requests to the app's server.
//!
//! An app signs in through the phone's own flows (`g3_native_plugins::Auth`),
//! whether it is a native build or a hosted one, whose web build runs in the
//! WebView beside a native host (the Dioxus fork's `dioxus-hosted`). A hosted
//! page is a wasm build, so it cannot tell the phone from its target; and its
//! session lives in the host's cookie jar, which the host's proxy sends with
//! every request the page makes. So the page asks the host which phone it is
//! on, and the host makes the sign-in requests, so the session they start is
//! the one the page then uses.

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

/// The phones with an app sign-in flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "hosted"),
    allow(
        dead_code,
        reason = "Without hosted mode a build finds only its own phone, or none."
    )
)]
pub(crate) enum Phone {
    Android,
    Ios,
}

/// The phone this app runs on: its target in a native build, its host's in a
/// hosted page. `None` in a browser and on a desktop, which run the web flows.
pub(crate) fn phone() -> Option<Phone> {
    #[cfg(target_os = "android")]
    return Some(Phone::Android);
    #[cfg(target_os = "ios")]
    return Some(Phone::Ios);
    #[cfg(all(not(any(target_os = "android", target_os = "ios")), feature = "hosted"))]
    return match dioxus::hosted::platform().as_deref() {
        Some("android") => Some(Phone::Android),
        Some("ios") => Some(Phone::Ios),
        _ => None,
    };
    #[cfg(all(
        not(any(target_os = "android", target_os = "ios")),
        not(feature = "hosted")
    ))]
    return None;
}

/// Whether this is a page in a desktop app's window. Its address is one on
/// `127.0.0.1` that no provider returns to, and the provider's page would open in
/// the system's browser, where the sign-in could not reach the app. So the
/// buttons are not offered there.
pub(crate) fn on_a_hosted_desktop() -> bool {
    #[cfg(all(target_arch = "wasm32", feature = "hosted"))]
    return dioxus::hosted::platform().is_some() && phone().is_none();
    #[cfg(not(all(target_arch = "wasm32", feature = "hosted")))]
    false
}

/// A request body for [`server_post`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(
    not(any(target_os = "android", target_os = "ios", target_arch = "wasm32")),
    allow(
        dead_code,
        reason = "Only an app's flows post; a server or desktop has none."
    )
)]
pub(crate) enum Body {
    Empty,
    Json(serde_json::Value),
    Form(Vec<(String, String)>),
}

/// The server's answer: its status and body.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(
    not(any(target_os = "android", target_os = "ios", target_arch = "wasm32")),
    allow(
        dead_code,
        reason = "Only an app's flows post; a server or desktop has none."
    )
)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) body: String,
}

/// `POST`s to the app's server with the native client, whose cookie jar holds
/// the session (`g3_auth::init`). In a hosted page the host makes it.
#[cfg(feature = "hosted")]
#[cfg_attr(
    not(any(target_os = "android", target_os = "ios", target_arch = "wasm32")),
    allow(
        dead_code,
        reason = "Only an app's flows post; a server or desktop has none."
    )
)]
#[dioxus::hosted::host]
pub(crate) async fn server_post(
    path: String,
    query: Vec<(String, String)>,
    body: Body,
) -> Result<Answer, dioxus::hosted::HostError> {
    native_post(path, query, body)
        .await
        .map_err(dioxus::hosted::HostError::new)
}

/// `POST`s to the app's server with the native client, whose cookie jar holds
/// the session (`g3_auth::init`). Without `hosted`, a wasm build is a browser,
/// which signs in through the web flows instead.
#[cfg(not(feature = "hosted"))]
#[cfg_attr(
    not(any(target_os = "android", target_os = "ios", target_arch = "wasm32")),
    allow(
        dead_code,
        reason = "Only an app's flows post; a server or desktop has none."
    )
)]
pub(crate) async fn server_post(
    path: String,
    query: Vec<(String, String)>,
    body: Body,
) -> Result<Answer, String> {
    #[cfg(not(target_arch = "wasm32"))]
    return native_post(path, query, body).await;
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (path, query, body);
        Err("App sign-in needs a native or hosted build.".to_string())
    }
}

/// The request itself, from a native build or a hosted app's host.
#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(
    not(any(target_os = "android", target_os = "ios", target_arch = "wasm32")),
    allow(
        dead_code,
        reason = "Only an app's flows post; a server or desktop has none."
    )
)]
async fn native_post(
    path: String,
    query: Vec<(String, String)>,
    body: Body,
) -> Result<Answer, String> {
    let client = dioxus::fullstack::GLOBAL_REQUEST_CLIENT
        .get()
        .ok_or_else(|| "The sign-in client is unavailable.".to_string())?;
    let mut url = dioxus::fullstack::reqwest::Url::parse(&format!(
        "{}{path}",
        dioxus::fullstack::get_server_url()
    ))
    .map_err(|error| error.to_string())?;
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(&query);
    }
    let request = client.post(url).header("accept", "application/json");
    let request = match body {
        Body::Empty => request,
        Body::Json(value) => request.json(&value),
        Body::Form(fields) => request.form(&fields),
    };
    let response = request.send().await.map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    let body = response.text().await.map_err(|error| error.to_string())?;
    Ok(Answer { status, body })
}

/// Waits for the phone's sign-in (one of `g3_native_plugins::Auth`'s
/// `sign_in_with_…` requests) to finish, for up to `timeout_secs`. A sign-in
/// that ends without a credential was `cancelled`.
#[cfg(any(target_os = "android", target_os = "ios", target_arch = "wasm32"))]
pub(crate) async fn await_credential(
    sign_in: impl std::future::Future<Output = Result<Option<String>, String>>,
    timeout_secs: u64,
    timed_out: &str,
    cancelled: &str,
) -> Result<String, String> {
    use std::task::Poll;

    let mut sign_in = std::pin::pin!(sign_in);
    let mut deadline = std::pin::pin!(dioxus_timers::sleep(std::time::Duration::from_secs(
        timeout_secs
    )));
    std::future::poll_fn(|context| {
        if let Poll::Ready(answer) = sign_in.as_mut().poll(context) {
            return Poll::Ready(answer?.ok_or_else(|| cancelled.to_string()));
        }
        if deadline.as_mut().poll(context).is_ready() {
            return Poll::Ready(Err(timed_out.to_string()));
        }
        Poll::Pending
    })
    .await
}
