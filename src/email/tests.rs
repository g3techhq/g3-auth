//! The flows end to end on in-memory SurrealDB, through a real session stack.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::{Extension, Query},
    http::Request,
    middleware::from_fn_with_state,
    routing::get,
};
use axum_session::{SessionConfig, SessionLayer, SessionStore};
use surrealdb::{
    Surreal,
    engine::local::{Db, Mem},
};
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::{AuthSessionLayer, SessionContext, SurrealSessionPool};

mod flows;

enum TestUser {}
impl AuthUser for TestUser {}

const PASSWORD: &str = "correct horse";

async fn database() -> Arc<Surreal<Db>> {
    let db = Surreal::new::<Mem>(()).await.expect("in-memory database");
    db.use_ns("test").use_db("test").await.expect("namespace");
    for schema in [crate::SESSIONS_SCHEMA, crate::ACCOUNT_TOKEN_SCHEMA] {
        db.query(schema)
            .await
            .unwrap()
            .check()
            .expect("schema applies");
    }
    Arc::new(db)
}

/// An account as an app's sign-up creates it: unconfirmed, not signed in.
async fn sign_up(db: &Surreal<Db>, key: &str, email: &str) -> RecordId {
    db.query(
        "CREATE type::record('user', $key) SET display_name = $key, email = $email, \
         password_hash = crypto::argon2::generate($password), email_verified = false, \
         session_epoch = 0",
    )
    .bind(("key", key.to_owned()))
    .bind(("email", email.to_owned()))
    .bind(("password", PASSWORD.to_owned()))
    .await
    .unwrap()
    .check()
    .unwrap();
    RecordId::new("user", key.to_owned())
}

fn token_in(link_text: &str) -> String {
    let start = link_text.find("token=").expect("a link") + "token=".len();
    link_text[start..start + 48].to_owned()
}

#[tokio::test]
async fn a_token_works_once_and_only_for_its_kind() {
    let db = database().await;
    let owner = sign_up(&db, "a", "a@example.com").await;

    let token = tokens::issue(&db, &owner, TokenKind::Verify)
        .await
        .unwrap()
        .expect("issued");
    assert_eq!(token.len(), 48);
    assert_eq!(
        tokens::issue(&db, &owner, TokenKind::Verify).await.unwrap(),
        None,
        "a second link within a minute is not sent"
    );

    assert!(
        !tokens::is_live(&db, &token, TokenKind::Reset)
            .await
            .unwrap()
    );
    assert!(
        tokens::redeem(&db, &token, TokenKind::Reset, Some(PASSWORD.into()))
            .await
            .unwrap()
            .is_none(),
        "a verification link cannot reset a password"
    );

    let redeemed = tokens::redeem(&db, &token, TokenKind::Verify, None)
        .await
        .unwrap()
        .expect("redeemed");
    assert_eq!(redeemed.owner, owner);
    assert_eq!(redeemed.email.as_deref(), Some("a@example.com"));
    assert!(
        tokens::redeem(&db, &token, TokenKind::Verify, None)
            .await
            .unwrap()
            .is_none(),
        "a replay finds nothing"
    );

    let verified: Option<bool> = db
        .query("RETURN user:a.email_verified")
        .await
        .unwrap()
        .take(0)
        .unwrap();
    assert_eq!(verified, Some(true));
}

#[tokio::test]
async fn an_expired_or_malformed_token_is_refused() {
    let db = database().await;
    let owner = sign_up(&db, "a", "a@example.com").await;
    let token = tokens::issue(&db, &owner, TokenKind::Reset)
        .await
        .unwrap()
        .unwrap();
    db.query("UPDATE account_token SET expires_at = time::now() - 1s")
        .await
        .unwrap()
        .check()
        .unwrap();

    assert!(
        !tokens::is_live(&db, &token, TokenKind::Reset)
            .await
            .unwrap()
    );
    assert!(
        tokens::redeem(&db, &token, TokenKind::Reset, Some(PASSWORD.into()))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !tokens::is_live(&db, "short", TokenKind::Reset)
            .await
            .unwrap()
    );
    assert!(
        !tokens::is_live(&db, &"!".repeat(48), TokenKind::Reset)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn only_the_hash_is_stored() {
    let db = database().await;
    let owner = sign_up(&db, "a", "a@example.com").await;
    let token = tokens::issue(&db, &owner, TokenKind::Verify)
        .await
        .unwrap()
        .unwrap();
    let stored: Vec<String> = db
        .query("SELECT VALUE token_hash FROM account_token")
        .await
        .unwrap()
        .take(0)
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0], token);
    assert_eq!(stored[0].len(), 64);
}
