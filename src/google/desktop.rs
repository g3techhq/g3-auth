//! Sign in with Google in a desktop app on Dioxus Native, which has no web
//! view to draw Google's button in: the system browser, Google's
//! authorization code with PKCE, and a loopback redirect, the flow Google
//! asks of installed apps (RFC 8252).
//!
//! The browser goes to Google with a fresh PKCE challenge, a random `state`
//! and the server's nonce; Google sends it back to a listener on
//! `127.0.0.1` that takes one request; the code is exchanged here for an ID
//! token, which the caller posts to the server's callback like the Android
//! and iOS buttons. The token names the **desktop** client, which the server
//! must trust ([`GoogleConfig::desktop_client_id`](super::GoogleConfig)).

use std::time::Duration;

use crate::loopback::{self, Answer};

/// Google's authorization endpoint.
const AUTHORIZE: &str = "https://accounts.google.com/o/oauth2/v2/auth";

/// Google's token endpoint.
const TOKEN: &str = "https://oauth2.googleapis.com/token";

/// How long to wait for the browser to come back before giving up.
const WAIT: Duration = Duration::from_secs(300);

/// Unpadded base64url, as PKCE and `state` use.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((n >> (18 - 6 * index)) & 63) as usize],
            ));
        }
    }
    out
}

/// `bytes` from the system's secure random source, as base64url.
fn random(bytes: usize) -> Result<String, String> {
    let mut buffer = vec![0; bytes];
    getrandom_v03::fill(&mut buffer).map_err(|_| "The system has no random source.".to_string())?;
    Ok(base64url(&buffer))
}

/// A PKCE verifier and its S256 challenge.
fn pkce() -> Result<(String, String), String> {
    use sha2::Digest as _;
    let verifier = random(32)?;
    let challenge = base64url(&sha2::Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

/// Where the browser is sent to sign in.
fn authorization_url(
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
    nonce: Option<&str>,
) -> String {
    let mut url = url::Url::parse(AUTHORIZE).expect("Google's endpoint is a URL");
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", "openid email profile")
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", state)
            .append_pair("prompt", "select_account");
        if let Some(nonce) = nonce {
            query.append_pair("nonce", nonce);
        }
    }
    url.into()
}

/// Read Google's redirect against the expected `state`.
fn read_redirect(query: &[(String, String)], state: &str) -> Answer<String> {
    if loopback::get(query, "state") != Some(state) {
        return Answer::Failed("Sign-in was answered for another request.".to_string());
    }
    if let Some(error) = loopback::get(query, "error") {
        return Answer::Failed(if error == "access_denied" {
            "Google sign-in was cancelled.".to_string()
        } else {
            format!("Google sign-in failed ({error}).")
        });
    }
    match loopback::get(query, "code") {
        Some(code) if !code.is_empty() => Answer::Done(code.to_owned()),
        _ => Answer::Failed("Google sent no authorization code.".to_string()),
    }
}

/// Sign in in the system browser with the desktop client and return Google's
/// ID token. With a `nonce`, Google signs it into the token.
pub(super) async fn sign_in(
    client_id: &str,
    client_secret: Option<&str>,
    nonce: Option<&str>,
) -> Result<String, String> {
    let (listener, port) = loopback::bind().await?;
    let redirect_uri = format!("http://127.0.0.1:{port}");
    let (verifier, challenge) = pkce()?;
    let state = random(24)?;
    let url = authorization_url(client_id, &redirect_uri, &challenge, &state, nonce);
    webbrowser::open(&url).map_err(|_| "Could not open the browser to sign in.".to_string())?;

    let code = tokio::time::timeout(
        WAIT,
        loopback::receive(listener, |query| read_redirect(query, &state)),
    )
    .await
    .map_err(|_| "Google sign-in timed out. Please try again.".to_string())??;

    let client = dioxus::fullstack::GLOBAL_REQUEST_CLIENT
        .get_or_init(dioxus::fullstack::ClientRequest::new_reqwest_client);
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("code_verifier", verifier.as_str()),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri.as_str()),
    ];
    if let Some(secret) = client_secret {
        form.push(("client_secret", secret));
    }
    let response = client
        .post(TOKEN)
        .header("accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err("Google did not accept the sign-in.".to_string());
    }
    let body = response.text().await.map_err(|error| error.to_string())?;
    let tokens: serde_json::Value =
        serde_json::from_str(&body).map_err(|error| error.to_string())?;
    tokens["id_token"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "Google returned no ID token.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_is_unpadded_and_url_safe() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"M"), "TQ");
        assert_eq!(base64url(b"Ma"), "TWE");
        assert_eq!(base64url(b"Man"), "TWFu");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn the_challenge_is_the_verifiers_s256() {
        // RFC 7636, appendix B.
        use sha2::Digest as _;
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            base64url(&sha2::Sha256::digest(verifier.as_bytes())),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let (verifier, challenge) = pkce().unwrap();
        assert!(verifier.len() >= 43, "{verifier}");
        assert_ne!(verifier, challenge);
    }

    #[test]
    fn the_authorization_url_carries_the_request() {
        let url = authorization_url(
            "desktop-id",
            "http://127.0.0.1:4321",
            "chal",
            "st",
            Some("n"),
        );
        let url = url::Url::parse(&url).unwrap();
        let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(url.host_str(), Some("accounts.google.com"));
        assert_eq!(pairs["client_id"], "desktop-id");
        assert_eq!(pairs["redirect_uri"], "http://127.0.0.1:4321");
        assert_eq!(pairs["code_challenge_method"], "S256");
        assert_eq!(pairs["state"], "st");
        assert_eq!(pairs["nonce"], "n");
        assert!(!authorization_url("id", "r", "c", "s", None).contains("nonce="));
    }

    #[test]
    fn only_a_redirect_with_the_right_state_gives_a_code() {
        let query = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        assert_eq!(
            read_redirect(&query(&[("state", "abc"), ("code", "4/xyz")]), "abc"),
            Answer::Done("4/xyz".to_string())
        );
        assert!(matches!(
            read_redirect(&query(&[("state", "evil"), ("code", "x")]), "abc"),
            Answer::Failed(_)
        ));
        assert!(matches!(
            read_redirect(&query(&[("code", "x")]), "abc"),
            Answer::Failed(_)
        ));
        assert_eq!(
            read_redirect(
                &query(&[("state", "abc"), ("error", "access_denied")]),
                "abc"
            ),
            Answer::Failed("Google sign-in was cancelled.".to_string())
        );
    }
}
