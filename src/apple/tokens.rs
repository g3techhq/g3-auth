//! Talking to Apple: identity-token verification, the code exchange and
//! revocation.

use std::{
    sync::{Mutex, OnceLock, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
    jwk::{Jwk, JwkSet},
};
use serde::{Deserialize, Serialize};

pub(super) const ISSUER: &str = "https://appleid.apple.com";

/// The claims this crate reads from an identity token.
#[derive(Debug, Deserialize)]
pub(super) struct Claims {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: Option<serde_json::Value>,
    pub nonce: Option<String>,
}

impl Claims {
    /// Apple sends the flag as a boolean or as the string `"true"`.
    pub fn email_is_verified(&self) -> bool {
        match &self.email_verified {
            Some(serde_json::Value::Bool(value)) => *value,
            Some(serde_json::Value::String(value)) => value == "true",
            _ => false,
        }
    }
}

/// Picks the JWT crypto backend. `jsonwebtoken` refuses to guess when two are
/// compiled in, and SurrealDB turns on `aws_lc_rs` in the same graph, so an app
/// that also asks for `rust_crypto` would panic here on the first sign-in.
/// Installing one is harmless when the app already did.
fn ensure_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
    });
}

pub(super) fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// One client for every call to Apple, so its connection pool is reused.
pub(super) fn http() -> Result<reqwest::Client> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client.clone());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    Ok(CLIENT.get_or_init(|| client).clone())
}

/// How long Apple's signing keys are used before they are fetched again.
const KEYS_TTL: Duration = Duration::from_secs(60 * 60);

/// A token naming a key the cache does not hold fetches the keys again, but
/// no more often than this: Apple's rotation is picked up within a minute,
/// and made-up key ids cannot turn every sign-in into a request to Apple.
const KEYS_REFETCH: Duration = Duration::from_secs(60);

struct CachedKeys {
    fetched_at: Instant,
    keys: JwkSet,
}

static KEYS: Mutex<Option<CachedKeys>> = Mutex::new(None);

/// What the cache can say about a key id.
#[derive(Debug)]
enum Cached {
    Key(Box<Jwk>),
    Fetch,
    Unknown,
}

fn cached_key(cache: Option<&CachedKeys>, kid: &str, now: Instant) -> Cached {
    let Some(cache) = cache else {
        return Cached::Fetch;
    };
    let age = now.saturating_duration_since(cache.fetched_at);
    if age >= KEYS_TTL {
        return Cached::Fetch;
    }
    match cache.keys.find(kid) {
        Some(jwk) => Cached::Key(Box::new(jwk.clone())),
        None if age >= KEYS_REFETCH => Cached::Fetch,
        None => Cached::Unknown,
    }
}

/// Apple's key `kid`, from the cache while it is fresh.
async fn signing_key(kid: &str) -> Result<Jwk> {
    let cached = {
        let cache = KEYS.lock().unwrap_or_else(PoisonError::into_inner);
        cached_key(cache.as_ref(), kid, Instant::now())
    };
    match cached {
        Cached::Key(jwk) => return Ok(*jwk),
        Cached::Unknown => bail!("the identity token names an unknown signing key"),
        Cached::Fetch => {}
    }
    let keys = http()?
        .get(format!("{ISSUER}/auth/keys"))
        .send()
        .await?
        .error_for_status()?
        .json::<JwkSet>()
        .await?;
    let jwk = keys.find(kid).cloned();
    *KEYS.lock().unwrap_or_else(PoisonError::into_inner) = Some(CachedKeys {
        fetched_at: Instant::now(),
        keys,
    });
    jwk.ok_or_else(|| anyhow!("the identity token names an unknown signing key"))
}

/// Checks `token`'s signature against `key`, and its issuer, audience, expiry
/// and nonce. `expected_nonce` is the value the token must carry.
pub(super) fn verify_with_key(
    token: &str,
    key: &DecodingKey,
    audience: &str,
    expected_nonce: &str,
) -> Result<Claims> {
    ensure_provider();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let claims = decode::<Claims>(token, key, &validation)?.claims;
    if claims.nonce.as_deref() != Some(expected_nonce) {
        bail!("the identity token's nonce does not match the challenge");
    }
    Ok(claims)
}

/// Verifies `token` with the Apple signing key it names (cached for up to
/// [`KEYS_TTL`]).
pub(super) async fn verify(token: &str, audience: &str, expected_nonce: &str) -> Result<Claims> {
    let kid = decode_header(token)?
        .kid
        .ok_or_else(|| anyhow!("the identity token has no key id"))?;
    let jwk = signing_key(&kid).await?;
    verify_with_key(
        token,
        &DecodingKey::from_jwk(&jwk)?,
        audience,
        expected_nonce,
    )
}

/// The sign-in key from the environment, if one is configured.
fn private_key() -> Result<Option<Vec<u8>>> {
    let inline = env("APPLE_PRIVATE_KEY");
    let path = env("APPLE_PRIVATE_KEY_PATH");
    if inline.is_some() && path.is_some() {
        bail!("configure only one of APPLE_PRIVATE_KEY or APPLE_PRIVATE_KEY_PATH");
    }
    if let Some(value) = inline {
        return Ok(Some(value.replace("\\n", "\n").into_bytes()));
    }
    path.map(|path| std::fs::read(&path).with_context(|| format!("reading {path}")))
        .transpose()
}

/// Whether the environment holds a complete Sign in with Apple key.
pub(super) fn key_configured() -> bool {
    env("APPLE_TEAM_ID").is_some()
        && env("APPLE_KEY_ID").is_some()
        && (env("APPLE_PRIVATE_KEY").is_some() || env("APPLE_PRIVATE_KEY_PATH").is_some())
}

/// Which parts of the Sign in with Apple key the environment holds. Names
/// only: nothing here ever carries a value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct KeyPresence {
    pub team_id: bool,
    pub key_id: bool,
    pub inline: bool,
    pub path: bool,
}

impl KeyPresence {
    pub fn from_env() -> Self {
        Self {
            team_id: env("APPLE_TEAM_ID").is_some(),
            key_id: env("APPLE_KEY_ID").is_some(),
            inline: env("APPLE_PRIVATE_KEY").is_some(),
            path: env("APPLE_PRIVATE_KEY_PATH").is_some(),
        }
    }

    /// What is wrong with the key, for a startup warning, or `None` when every
    /// part is there. Names the missing variables, never a value.
    pub fn problem(self) -> Option<String> {
        if self.inline && self.path {
            return Some(
                "both APPLE_PRIVATE_KEY and APPLE_PRIVATE_KEY_PATH are set; configure only one"
                    .into(),
            );
        }
        let missing: Vec<&str> = [
            (!self.team_id).then_some("APPLE_TEAM_ID"),
            (!self.key_id).then_some("APPLE_KEY_ID"),
            (!self.inline && !self.path).then_some("APPLE_PRIVATE_KEY or APPLE_PRIVATE_KEY_PATH"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if missing.is_empty() {
            return None;
        }
        let what = if missing.len() == 3 {
            "no Sign in with Apple key is configured".to_string()
        } else {
            format!(
                "the Sign in with Apple key is incomplete (missing {})",
                missing.join(", ")
            )
        };
        Some(what)
    }
}

/// Reads and parses the configured key, so a bad one shows at startup rather
/// than at the first sign-in. The message names the problem, never the key.
pub(super) fn check_private_key() -> Result<(), &'static str> {
    let pem = match private_key() {
        Ok(Some(pem)) => pem,
        Ok(None) => return Ok(()),
        Err(_) => return Err("the Sign in with Apple key could not be read"),
    };
    ensure_provider();
    EncodingKey::from_ec_pem(&pem)
        .map(|_| ())
        .map_err(|_| "the Sign in with Apple key is not a PEM EC (P-256) private key")
}

/// The startup warning for a router that cannot get refresh tokens, or
/// `None` when the key is complete and readable.
pub(super) fn key_warning(
    presence: KeyPresence,
    readable: Result<(), &'static str>,
) -> Option<String> {
    let problem = presence
        .problem()
        .or_else(|| readable.err().map(str::to_owned))?;
    Some(format!(
        "g3-auth: Sign in with Apple is configured, but {problem}. Without the key the \
         authorization code is not exchanged, so new accounts get no refresh token and \
         `revoke_token` cannot unlink them from Apple when they are deleted (App Store \
         guideline 5.1.1(v)). An account signed in now has to sign in with Apple again \
         once the key is configured before it can be revoked."
    ))
}

/// The short-lived JWT that authenticates this app to Apple's token endpoints.
fn client_secret(client_id: &str) -> Result<String> {
    #[derive(Serialize)]
    struct SecretClaims<'a> {
        iss: &'a str,
        iat: u64,
        exp: u64,
        aud: &'a str,
        sub: &'a str,
    }

    let team = env("APPLE_TEAM_ID").ok_or_else(|| anyhow!("APPLE_TEAM_ID is not configured"))?;
    let key_id = env("APPLE_KEY_ID").ok_or_else(|| anyhow!("APPLE_KEY_ID is not configured"))?;
    let pem = private_key()?.ok_or_else(|| anyhow!("APPLE_PRIVATE_KEY is not configured"))?;
    ensure_provider();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(key_id);
    Ok(encode(
        &header,
        &SecretClaims {
            iss: &team,
            iat: now,
            exp: now + 300,
            aud: ISSUER,
            sub: client_id,
        },
        &EncodingKey::from_ec_pem(&pem)?,
    )?)
}

/// What Apple's token endpoint returns for an authorization code.
pub(super) struct Exchanged {
    pub id_token: String,
    pub refresh_token: Option<String>,
}

pub(super) async fn exchange_code(
    client_id: &str,
    code: &str,
    redirect_uri: Option<&str>,
) -> Result<Exchanged> {
    #[derive(Deserialize)]
    struct Response {
        id_token: Option<String>,
        refresh_token: Option<String>,
        error: Option<String>,
    }

    let secret = client_secret(client_id)?;
    let mut form = vec![
        ("client_id", client_id),
        ("client_secret", secret.as_str()),
        ("code", code),
        ("grant_type", "authorization_code"),
    ];
    if let Some(redirect_uri) = redirect_uri {
        form.push(("redirect_uri", redirect_uri));
    }
    let response = http()?
        .post(format!("{ISSUER}/auth/token"))
        .form(&form)
        .send()
        .await?;
    let status = response.status();
    let body: Response = response.json().await?;
    if !status.is_success() {
        bail!(
            "Apple rejected the authorization code: {}",
            body.error.unwrap_or_else(|| status.to_string())
        );
    }
    Ok(Exchanged {
        id_token: body
            .id_token
            .ok_or_else(|| anyhow!("Apple's token response had no identity token"))?,
        refresh_token: body.refresh_token,
    })
}

pub(super) async fn revoke(client_id: &str, refresh_token: &str) -> Result<()> {
    let secret = client_secret(client_id)?;
    http()?
        .post(format!("{ISSUER}/auth/revoke"))
        .form(&[
            ("client_id", client_id),
            ("client_secret", secret.as_str()),
            ("token", refresh_token),
            ("token_type_hint", "refresh_token"),
        ])
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway keys made for these tests; they sign nothing real.
    const SIGNER: &str = include_str!("test_keys/signer.pem");

    const SIGNER_PUBLIC: &str = include_str!("test_keys/signer.pub.pem");

    const OTHER: &str = include_str!("test_keys/other.pem");

    const AUDIENCE: &str = "com.example.services";

    const NONCE: &str = "the-nonce";

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn token_with(pem: &str, claims: serde_json::Value) -> String {
        ensure_provider();
        encode(
            &Header::new(Algorithm::RS256),
            &claims,
            &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    fn claims(overrides: serde_json::Value) -> serde_json::Value {
        let mut claims = serde_json::json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "001234.abc",
            "exp": now() + 600,
            "iat": now(),
            "nonce": NONCE,
            "email": "avery@example.com",
            "email_verified": "true",
        });
        for (key, value) in overrides.as_object().unwrap() {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(key);
            } else {
                claims[key] = value.clone();
            }
        }
        claims
    }

    fn check(token: &str) -> Result<Claims> {
        let key = DecodingKey::from_rsa_pem(SIGNER_PUBLIC.as_bytes()).unwrap();
        verify_with_key(token, &key, AUDIENCE, NONCE)
    }

    #[test]
    fn a_genuine_token_verifies_and_reads_the_string_flag() {
        let claims = check(&token_with(SIGNER, claims(serde_json::json!({})))).unwrap();
        assert_eq!(claims.sub, "001234.abc");
        assert_eq!(claims.email.as_deref(), Some("avery@example.com"));
        assert!(claims.email_is_verified());
    }

    #[test]
    fn the_verified_flag_is_a_boolean_or_the_string_true_and_nothing_else() {
        let flag = |value: serde_json::Value| {
            check(&token_with(
                SIGNER,
                claims(serde_json::json!({ "email_verified": value })),
            ))
            .unwrap()
            .email_is_verified()
        };
        assert!(flag(serde_json::json!(true)));
        assert!(flag(serde_json::json!("true")));
        assert!(!flag(serde_json::json!(false)));
        assert!(!flag(serde_json::json!("false")));
        assert!(!flag(serde_json::json!(1)));
        assert!(
            !check(&token_with(
                SIGNER,
                claims(serde_json::json!({ "email_verified": null }))
            ))
            .unwrap()
            .email_is_verified()
        );
    }

    #[test]
    fn a_token_is_refused_for_every_way_it_can_be_wrong() {
        let refused = |token: String| assert!(check(&token).is_err());
        // Someone else's key.
        refused(token_with(OTHER, claims(serde_json::json!({}))));
        // Another app's audience, another issuer, expired, a replayed nonce.
        refused(token_with(
            SIGNER,
            claims(serde_json::json!({ "aud": "com.example.other" })),
        ));
        refused(token_with(
            SIGNER,
            claims(serde_json::json!({ "iss": "https://evil.example" })),
        ));
        refused(token_with(
            SIGNER,
            claims(serde_json::json!({ "exp": now() - 3600 })),
        ));
        refused(token_with(
            SIGNER,
            claims(serde_json::json!({ "nonce": "another" })),
        ));
        refused(token_with(
            SIGNER,
            claims(serde_json::json!({ "nonce": null })),
        ));
        refused(token_with(
            SIGNER,
            claims(serde_json::json!({ "sub": null })),
        ));
    }

    #[test]
    fn a_token_signed_with_the_public_key_as_an_hmac_secret_is_refused() {
        // The classic algorithm-confusion forgery.
        ensure_provider();
        let forged = encode(
            &Header::new(Algorithm::HS256),
            &claims(serde_json::json!({})),
            &EncodingKey::from_secret(SIGNER_PUBLIC.as_bytes()),
        )
        .unwrap();
        assert!(check(&forged).is_err());
    }

    fn key_set(kids: &[&str]) -> JwkSet {
        let keys: Vec<_> = kids
            .iter()
            .map(|kid| {
                serde_json::json!({
                    "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
                    "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw",
                    "e": "AQAB",
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({ "keys": keys })).unwrap()
    }

    #[test]
    fn apple_keys_are_cached_for_a_bounded_time() {
        let start = Instant::now();
        let cache = CachedKeys {
            fetched_at: start,
            keys: key_set(&["a", "b"]),
        };
        assert!(matches!(cached_key(None, "a", start), Cached::Fetch));
        assert!(matches!(
            cached_key(Some(&cache), "a", start),
            Cached::Key(_)
        ));
        assert!(matches!(
            cached_key(Some(&cache), "b", start + KEYS_TTL - Duration::from_secs(1)),
            Cached::Key(_)
        ));
        // Stale keys are fetched again, whatever the token names.
        assert!(matches!(
            cached_key(Some(&cache), "a", start + KEYS_TTL),
            Cached::Fetch
        ));
        // An unknown key id is refused straight after a fetch, and refetches
        // (for Apple's rotation) once the cache is a minute old.
        assert!(matches!(
            cached_key(Some(&cache), "new", start),
            Cached::Unknown
        ));
        assert!(matches!(
            cached_key(Some(&cache), "new", start + KEYS_REFETCH),
            Cached::Fetch
        ));
    }

    #[test]
    fn a_missing_or_partial_key_is_named_without_values() {
        let all = KeyPresence {
            team_id: true,
            key_id: true,
            inline: true,
            path: false,
        };
        assert_eq!(all.problem(), None);
        assert_eq!(key_warning(all, Ok(())), None);

        let none = KeyPresence::default();
        assert!(
            none.problem()
                .unwrap()
                .contains("no Sign in with Apple key")
        );

        let partial = KeyPresence {
            team_id: true,
            ..KeyPresence::default()
        };
        let problem = partial.problem().unwrap();
        assert!(problem.contains("APPLE_KEY_ID"), "{problem}");
        assert!(
            problem.contains("APPLE_PRIVATE_KEY or APPLE_PRIVATE_KEY_PATH"),
            "{problem}"
        );
        assert!(!problem.contains("APPLE_TEAM_ID"), "{problem}");

        let both = KeyPresence { path: true, ..all };
        assert!(both.problem().unwrap().contains("only one"));

        let warning =
            key_warning(all, Err("the Sign in with Apple key could not be read")).unwrap();
        assert!(warning.contains("could not be read"));
        assert!(warning.contains("revoke_token"));
    }

    #[test]
    fn the_client_secret_needs_a_complete_key() {
        // No Apple key is configured in the test environment.
        if !key_configured() {
            assert!(client_secret("com.example.services").is_err());
        }
    }
}
