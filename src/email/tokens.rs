//! Single-use links: issued into `account_token`, redeemed once.
//!
//! The token is made and hashed by the database (`rand::string`,
//! `crypto::sha256`), so only its hash is stored and the plain token exists
//! only in the email.

use surrealdb::{Connection, Surreal};
use surrealdb_types::{RecordId, SurrealValue};

use crate::traced::Traced;

/// What a link does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// Confirms the account's email. Lasts 24 hours.
    Verify,
    /// Sets a new password. Lasts 30 minutes.
    Reset,
}

impl TokenKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::Reset => "reset",
        }
    }
}

/// Issues a link of `kind` for `owner` and returns its token, replacing any
/// earlier one of that kind. `None` when one was issued in the last minute:
/// the email already on its way still works, and a burst of requests cannot
/// fill someone's inbox.
pub(crate) async fn issue<C: Connection>(
    db: &Surreal<C>,
    owner: &RecordId,
    kind: TokenKind,
) -> surrealdb::Result<Option<String>> {
    let mut response = db
        .query(
            "BEGIN TRANSACTION;
             DELETE account_token WHERE expires_at < time::now();
             LET $recent = (SELECT VALUE id FROM account_token
                 WHERE owner = $owner AND kind = $kind AND created_at > time::now() - 1m);
             LET $secret = IF array::len($recent) = 0 { rand::string(48) } ELSE { NONE };
             IF $secret != NONE {
                 DELETE account_token WHERE owner = $owner AND kind = $kind;
                 CREATE account_token SET
                     owner = $owner,
                     kind = $kind,
                     token_hash = crypto::sha256($secret),
                     created_at = time::now(),
                     expires_at = time::now() + (IF $kind = 'verify' { 24h } ELSE { 30m });
             };
             RETURN $secret;
             COMMIT TRANSACTION;",
        )
        .bind(("owner", owner.clone()))
        .bind(("kind", kind.as_str()))
        .traced("auth.tokens.issue")
        .await?
        .check()?;
    // BEGIN and COMMIT count as statements; the RETURN is just before COMMIT.
    let last = response.num_statements() - 2;
    response.take::<Option<String>>(last)
}

/// Whether `token` is a live link of `kind`, without using it up.
pub(crate) async fn is_live<C: Connection>(
    db: &Surreal<C>,
    token: &str,
    kind: TokenKind,
) -> surrealdb::Result<bool> {
    if !well_formed(token) {
        return Ok(false);
    }
    let count: Option<i64> = db
        .query(
            "RETURN count(SELECT id FROM account_token
                 WHERE token_hash = crypto::sha256($secret) AND kind = $kind AND expires_at > time::now());",
        )
        .bind(("secret", token.to_owned()))
        .bind(("kind", kind.as_str()))
        .traced("auth.tokens.is_live")
        .await?
        .check()?
        .take(0)?;
    Ok(count.unwrap_or(0) > 0)
}

/// The account a link was redeemed for.
#[derive(Debug, SurrealValue)]
pub(crate) struct Redeemed {
    pub(crate) owner: RecordId,
    pub(crate) email: Option<String>,
    pub(crate) session_epoch: i64,
}

/// Uses up `token` and applies it in one transaction: a verification marks
/// the email verified; a reset stores `new_password`'s hash, marks the email
/// verified (the link proved it) and moves `session_epoch` on so every other
/// session ends. `None` for an unknown, used, expired or wrong-kind token.
pub(crate) async fn redeem<C: Connection>(
    db: &Surreal<C>,
    token: &str,
    kind: TokenKind,
    new_password: Option<String>,
) -> surrealdb::Result<Option<Redeemed>> {
    if !well_formed(token) {
        return Ok(None);
    }
    let mut response = db
        .query(
            "BEGIN TRANSACTION;
             LET $found = (DELETE account_token
                 WHERE token_hash = crypto::sha256($secret) AND kind = $kind AND expires_at > time::now()
                 RETURN BEFORE);
             LET $owner = $found[0].owner;
             IF $owner != NONE AND record::exists($owner) {
                 IF $kind = 'reset' {
                     UPDATE $owner SET
                         password_hash = crypto::argon2::generate($password),
                         email_verified = true,
                         session_epoch = (session_epoch ?? 0) + 1;
                 } ELSE {
                     UPDATE $owner SET email_verified = true;
                 };
                 DELETE account_token WHERE owner = $owner AND kind = $kind;
             };
             RETURN IF $owner != NONE AND record::exists($owner) {
                 { owner: $owner, email: $owner.email, session_epoch: $owner.session_epoch ?? 0 }
             } ELSE { NONE };
             COMMIT TRANSACTION;",
        )
        .bind(("secret", token.to_owned()))
        .bind(("kind", kind.as_str()))
        .bind(("password", new_password))
        .traced("auth.tokens.redeem")
        .await?
        .check()?;
    // BEGIN and COMMIT count as statements; the RETURN is just before COMMIT.
    let last = response.num_statements() - 2;
    response.take::<Option<Redeemed>>(last)
}

/// Tokens are 48 letters and digits; anything else is not worth a query.
fn well_formed(token: &str) -> bool {
    token.len() == 48 && token.bytes().all(|byte| byte.is_ascii_alphanumeric())
}
