//! Ending every other session when a password is reset.
//!
//! The account row carries `session_epoch`, which a reset moves on. Each
//! session remembers the epoch it signed in under, and
//! [`enforce_credential_epoch`] signs out any whose epoch is stale. Comparing
//! on every request, rather than deleting session rows, also reaches
//! sessions axum_session holds in memory, which a deleted row would not.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use surrealdb::{Connection, Surreal};
use surrealdb_types::RecordId;

use crate::{AuthSession, AuthUser, is_static_asset, traced::Traced};

/// The epoch a session signed in under. Missing means 0, so sessions from
/// before an app adopted this stay signed in until the first reset.
pub(crate) const EPOCH_KEY: &str = "credential_epoch";

/// Whose epoch [`EPOCH_KEY`] is. A sign-in that stamps its own epoch (the
/// password check read it) sets this, so the middleware does not restamp it
/// with a newer one a reset made in the meantime.
const EPOCH_USER_KEY: &str = "credential_epoch_user";

/// axum_session_auth's default key for the signed-in account. The
/// middleware reads it after the handler, when a sign-in may have changed it.
const USER_KEY: &str = "user_auth_session_id";

/// Signs `user_key` in on a new session id, keeps it across browser
/// restarts, and stamps the epoch its credential was checked under.
pub(crate) fn start_session<U: AuthUser, C: Connection>(
    auth_session: &AuthSession<U, C>,
    user_key: String,
    epoch: i64,
) {
    auth_session.login_user(user_key.clone());
    // `login_user` renews in axum_session_auth 0.20; renewing here as well
    // keeps a planted session id from surviving sign-in regardless.
    auth_session.session.renew();
    auth_session.remember_user(true);
    auth_session.session.set(EPOCH_KEY, epoch);
    auth_session.session.set(EPOCH_USER_KEY, user_key);
}

/// The account's current epoch; `None` when the account is gone.
async fn current_epoch<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    user_key: &str,
) -> surrealdb::Result<Option<i64>> {
    db.query("RETURN IF record::exists($record) { $record.session_epoch ?? 0 } ELSE { NONE };")
        .bind(("record", RecordId::new(U::TABLE, user_key.to_owned())))
        .traced("auth.epoch.current_epoch")
        .await?
        .check()?
        .take(0)
}

/// Signs out a session whose credential was replaced by a password reset,
/// and stamps the current epoch on any sign-in that did not stamp its own
/// (Google, Apple, a guest). Answers `503` when the database cannot say,
/// rather than let a possibly revoked session through.
///
/// Layer it between [`AuthSessionLayer`](crate::AuthSessionLayer) and the
/// guard, with the database as its state, so the guard and every handler
/// see the signed-out session:
///
/// ```ignore
/// .layer(from_fn_with_state(guard, require_session::<AppUser, Client>))
/// .layer(from_fn_with_state(Arc::clone(&db), enforce_credential_epoch::<AppUser, Client>))
/// .layer(AuthSessionLayer::<AppUser, Client>::new(Some(Arc::clone(&db))))
/// ```
///
/// Reads the account under axum_session_auth's default session key; an app
/// using `AuthConfig::with_session_id` cannot use it yet.
pub async fn enforce_credential_epoch<U: AuthUser, C: Connection>(
    State(db): State<Arc<Surreal<C>>>,
    auth: AuthSession<U, C>,
    mut request: Request,
    next: Next,
) -> Response {
    if is_static_asset(request.uri().path()) {
        return next.run(request).await;
    }

    let mut before = auth
        .current_user
        .as_ref()
        .filter(|user| !user.anonymous && !user.id.is_empty())
        .map(|user| user.id.clone());

    if let Some(user_key) = before.clone() {
        let Ok(current) = current_epoch::<U, C>(&db, &user_key).await else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "The account service is temporarily unavailable.",
            )
                .into_response();
        };
        let stamped_for = auth.session.get::<String>(EPOCH_USER_KEY);
        let stamped = if stamped_for.as_deref().is_none_or(|key| key == user_key) {
            auth.session.get::<i64>(EPOCH_KEY).unwrap_or(0)
        } else {
            // Stamped for someone else: this session's account never had
            // its own, so it counts as 0.
            0
        };

        if current != Some(stamped) {
            auth.logout_user();
            let mut signed_out = auth.clone();
            signed_out.current_user = None;
            signed_out.id = String::new();
            request.extensions_mut().insert(signed_out);
            before = None;
        }
    }

    let stamp = |auth: &AuthSession<U, C>| {
        (
            auth.session.get::<String>(EPOCH_USER_KEY),
            auth.session.get::<i64>(EPOCH_KEY),
        )
    };
    let stamp_before = stamp(&auth);

    let response = next.run(request).await;

    // A handler that signed someone in without stamping (the Google and
    // Apple callbacks, a guest sign-in): stamp what the account has now.
    // Ordinary requests never change the account, so they never restamp.
    let after = auth.session.get::<String>(USER_KEY);
    if after != before
        && let Some(user_key) = after
        && stamp(&auth) == stamp_before
        && let Ok(Some(epoch)) = current_epoch::<U, C>(&db, &user_key).await
    {
        auth.session.set(EPOCH_KEY, epoch);
        auth.session.set(EPOCH_USER_KEY, user_key);
    }

    response
}
