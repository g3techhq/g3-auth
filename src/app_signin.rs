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
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    match dioxus::hosted::platform().as_deref() {
        Some("android") => Some(Phone::Android),
        Some("ios") => Some(Phone::Ios),
        _ => None,
    }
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
#[cfg_attr(
    not(any(target_os = "android", target_os = "ios", target_arch = "wasm32")),
    allow(
        dead_code,
        reason = "Only an app's flows post; a server or desktop has none."
    )
)]
#[host]
pub(crate) async fn server_post(
    path: String,
    query: Vec<(String, String)>,
    body: Body,
) -> Result<Answer, HostError> {
    let client = dioxus::fullstack::GLOBAL_REQUEST_CLIENT
        .get()
        .ok_or_else(|| HostError::new("The sign-in client is unavailable."))?;
    let mut url = dioxus::fullstack::reqwest::Url::parse(&format!(
        "{}{path}",
        dioxus::fullstack::get_server_url()
    ))?;
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(&query);
    }
    let request = client.post(url).header("accept", "application/json");
    let request = match body {
        Body::Empty => request,
        Body::Json(value) => request.json(&value),
        Body::Form(fields) => request.form(&fields),
    };
    let response = request.send().await?;
    let status = response.status().as_u16();
    let body = response.text().await?;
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
    let mut deadline = std::pin::pin!(dioxus::timers::sleep(std::time::Duration::from_secs(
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
