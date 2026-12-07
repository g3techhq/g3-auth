//! Sign in with Apple in a desktop app: Android's handoff, in the system
//! browser, with the server's last redirect going to a listener on
//! `127.0.0.1` instead of an App Link. See the [module](super) docs.

use std::time::Duration;

use super::AppleSignedIn;
use crate::loopback::{self, Answer};

/// The challenge lasts ten minutes.
const WAIT: Duration = Duration::from_secs(600);

/// Read the server's redirect: the one-time code, or nothing to collect.
fn read_return(query: &[(String, String)]) -> Answer<String> {
    match loopback::get(query, super::APPLE_HANDOFF_PARAM) {
        Some(code) if !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            Answer::Done(code.to_owned())
        }
        _ => Answer::Failed("Sign in with Apple returned no sign-in.".to_string()),
    }
}

/// Ask the server for a handoff challenge that returns to a listener here,
/// sign in on Apple's page in the system browser, and collect the session
/// with the returned code and the secret that never left the app.
pub(super) async fn sign_in(return_to: Option<String>) -> Result<AppleSignedIn, String> {
    let client = dioxus::fullstack::GLOBAL_REQUEST_CLIENT
        .get_or_init(dioxus::fullstack::ClientRequest::new_reqwest_client);
    let base = dioxus::fullstack::get_server_url();
    let (listener, port) = loopback::bind().await?;

    let challenge: super::AppleChallenge = client
        .post(format!("{base}{}", super::APPLE_PREPARE_PATH))
        .json(&super::ApplePrepare {
            native: false,
            return_to,
            handoff: true,
            loopback_port: Some(port),
        })
        .send()
        .await
        .map_err(|error| error.to_string())?
        .error_for_status()
        .map_err(|error| error.to_string())?
        .json()
        .await
        .map_err(|error| error.to_string())?;
    // A server from before the handoff answers a web challenge instead, and
    // one from before the loopback return names the App Link.
    let handoff = challenge
        .handoff
        .filter(|handoff| handoff.return_url == format!("http://127.0.0.1:{port}/"))
        .ok_or_else(|| "This server cannot sign in with Apple on the desktop yet.".to_string())?;

    webbrowser::open(&handoff.start_url)
        .map_err(|_| "Could not open the browser to sign in.".to_string())?;
    let code = tokio::time::timeout(WAIT, loopback::receive(listener, read_return))
        .await
        .map_err(|_| "Sign in with Apple timed out.".to_string())??;

    let response = client
        .post(format!("{base}{}", super::APPLE_HANDOFF_PATH))
        .header("accept", "application/json")
        .form(&super::AppleHandoffRedeem {
            code,
            secret: handoff.secret,
        })
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err("Sign in with Apple could not be completed.".to_string());
    }
    let body = response.text().await.map_err(|error| error.to_string())?;
    serde_json::from_str(&body).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_well_formed_code_is_collected() {
        let query = |value: &str| {
            vec![(
                super::super::APPLE_HANDOFF_PARAM.to_owned(),
                value.to_owned(),
            )]
        };
        assert_eq!(
            read_return(&query("Ab12")),
            Answer::Done("Ab12".to_string())
        );
        assert!(matches!(read_return(&query("")), Answer::Failed(_)));
        assert!(matches!(read_return(&query("a<b")), Answer::Failed(_)));
        assert!(matches!(read_return(&[]), Answer::Failed(_)));
    }
}
