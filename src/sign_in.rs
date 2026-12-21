//! Who was already signed in when a Google or Apple sign-in started.
//!
//! A guest who signs in with a provider should keep their account, so the
//! app's [`GoogleAccounts`](crate::google::GoogleAccounts) or
//! [`AppleAccounts`](crate::apple::AppleAccounts) is told who that was and can
//! attach the provider to it instead of creating a new account.
//!
//! On the web the callback is a cross-site post, and the session cookie
//! (`SameSite=Lax`) does not ride along with it, so the callback cannot see
//! the session. A same-site request made before the visitor leaves records the
//! signed-in account under a single-use token that comes back with the
//! callback: Apple's `state`, or the cookie Google's prepare request sets.
//! Native flows post from the app's own HTTP client, which carries the session.
//!
//! Load [`SIGN_IN_LINK_SCHEMA`](crate::SIGN_IN_LINK_SCHEMA) with the sessions
//! schema.

use serde::Deserialize;
use surrealdb::{Connection, Surreal};
use surrealdb_types::SurrealValue;

use crate::{AuthSession, AuthUser, SessionUser, traced::Traced};

/// What a provider sign-in knows about the visitor besides the provider's
/// identity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignInContext {
    /// The account record's key of whoever was signed in when the sign-in
    /// started, if anyone. g3-auth does not know which accounts are guests:
    /// check the app's own record (no email, no provider yet) in the same
    /// query that attaches the provider, so two sign-ins cannot both claim it.
    pub signed_in_user: Option<String>,
}

impl SignInContext {
    /// A sign-in started by `user_id`.
    pub fn signed_in(user_id: impl Into<String>) -> Self {
        Self {
            signed_in_user: Some(user_id.into()),
        }
    }

    /// The session's account when the callback can see it (a native client),
    /// else the one `recalled` from the link the sign-in started with.
    pub(crate) fn resolve<U>(session_user: &SessionUser<U>, recalled: Option<String>) -> Self {
        let from_session = (!session_user.anonymous && !session_user.id.is_empty())
            .then(|| session_user.id.clone());
        Self {
            signed_in_user: from_session.or(recalled),
        }
    }
}

/// Signs `user_id` in on this request's session under a **new session id**,
/// and keeps it signed in across browser restarts.
///
/// A native client's callback carries the session it already had (a guest's,
/// or one planted before sign-in), so keeping that id would let whoever knows
/// it share the signed-in session. `login_user` renews the id in
/// axum_session_auth 0.20; renewing here as well keeps that guarantee from
/// resting on an upstream detail. Renewing twice is the same as once: it only
/// flags the session, and the session layer swaps the id after the handler.
pub(crate) fn start_session<U: AuthUser, C: Connection>(
    auth_session: &AuthSession<U, C>,
    user_id: String,
) {
    auth_session.login_user(user_id);
    auth_session.session.renew();
    auth_session.remember_user(true);
}

#[derive(Deserialize, SurrealValue)]
struct Link {
    user: String,
}

/// Records that the session's account started a sign-in, under `token` (or a
/// fresh random one), and returns the token. Nothing for a signed-out visitor.
pub(crate) async fn remember<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    session_user: &SessionUser<U>,
    token: Option<String>,
) -> surrealdb::Result<Option<String>> {
    if session_user.anonymous || session_user.id.is_empty() {
        return Ok(None);
    }
    db.query(
        "DELETE sign_in_link WHERE expires_at < time::now(); \
         CREATE sign_in_link SET token = $link_token ?? rand::string(40), user = $user, \
         expires_at = time::now() + 1h RETURN VALUE token;",
    )
    .bind(("link_token", token))
    .bind(("user", session_user.id.clone()))
    .traced("auth.sign_in.remember")
    .await?
    .take::<Option<String>>(1)
}

/// The account a sign-in was started by. Single use: a replayed or expired
/// token finds nothing.
pub(crate) async fn recall<C: Connection>(
    db: &Surreal<C>,
    token: &str,
) -> surrealdb::Result<Option<String>> {
    Ok(db
        .query("DELETE sign_in_link WHERE token = $link_token AND expires_at > time::now() RETURN BEFORE")
        .bind(("link_token", token.to_owned()))
        .traced("auth.sign_in.recall")
        .await?
        .take::<Vec<Link>>(0)?
        .into_iter()
        .next()
        .map(|link| link.user))
}

#[cfg(test)]
mod tests {
    use super::*;
    use surrealdb::engine::local::{Db, Mem};

    enum TestUser {}
    impl AuthUser for TestUser {}

    async fn database() -> Surreal<Db> {
        let db = Surreal::new::<Mem>(()).await.expect("in-memory database");
        db.use_ns("test").use_db("test").await.expect("namespace");
        db.query(crate::SIGN_IN_LINK_SCHEMA)
            .await
            .expect("schema")
            .check()
            .expect("schema applies");
        db
    }

    #[tokio::test]
    async fn a_link_names_who_started_the_sign_in_once() {
        let db = database().await;
        let guest = SessionUser::<TestUser>::signed_in("guest1", "");
        let token = remember(&db, &guest, None).await.unwrap().expect("issued");
        assert_eq!(token.len(), 40);

        assert_eq!(
            recall(&db, &token).await.unwrap().as_deref(),
            Some("guest1")
        );
        assert_eq!(
            recall(&db, &token).await.unwrap(),
            None,
            "a replay finds nothing"
        );
        assert_eq!(recall(&db, "never-issued").await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_given_token_is_kept_and_a_signed_out_visitor_gets_none() {
        let db = database().await;
        let guest = SessionUser::<TestUser>::signed_in("guest1", "");
        let token = remember(&db, &guest, Some("apple-state".into()))
            .await
            .unwrap();
        assert_eq!(token.as_deref(), Some("apple-state"));
        assert_eq!(
            recall(&db, "apple-state").await.unwrap().as_deref(),
            Some("guest1")
        );

        let anonymous = SessionUser::<TestUser>::anonymous();
        assert_eq!(remember(&db, &anonymous, None).await.unwrap(), None);
    }

    #[tokio::test]
    async fn an_expired_link_is_refused_and_swept() {
        let db = database().await;
        db.query(
            "CREATE sign_in_link SET token = 'old', user = 'guest1', \
             expires_at = time::now() - 1m",
        )
        .await
        .unwrap()
        .check()
        .unwrap();
        assert_eq!(recall(&db, "old").await.unwrap(), None);

        let guest = SessionUser::<TestUser>::signed_in("guest2", "");
        remember(&db, &guest, None).await.unwrap();
        let left: Vec<String> = db
            .query("SELECT VALUE token FROM sign_in_link")
            .await
            .unwrap()
            .take(0)
            .unwrap();
        assert_eq!(left.len(), 1, "issuing sweeps what expired");
        assert_ne!(left[0], "old");
    }

    /// The session id a response sets, if any.
    fn set_session_id(response: &axum::response::Response) -> Option<String> {
        response
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookie| {
                cookie
                    .strip_prefix("session=")
                    .map(|rest| rest.split(';').next().unwrap_or_default().to_owned())
            })
            .filter(|id| !id.is_empty())
    }

    #[tokio::test]
    async fn a_social_sign_in_moves_the_session_to_a_new_id() {
        use std::sync::Arc;

        use axum::{Router, body::Body, extract::Extension, http::Request, routing::get};
        use axum_session::{SessionConfig, SessionLayer, SessionStore};
        use tower::ServiceExt;

        use crate::{AuthSessionLayer, SessionContext, SurrealSessionPool};

        let db = Arc::new(database().await);
        db.query(crate::SESSIONS_SCHEMA)
            .await
            .unwrap()
            .check()
            .unwrap();
        db.query("CREATE user:guest1 SET display_name = 'Guest'; CREATE user:member1 SET display_name = 'Member';")
            .await
            .unwrap()
            .check()
            .unwrap();
        let store = SessionStore::new(
            Some(SurrealSessionPool::new(Arc::clone(&db))),
            SessionConfig::default().with_secure(false),
        )
        .await
        .unwrap();

        async fn guest(context: SessionContext<TestUser, Db>) -> &'static str {
            // A guest session, as a native client holds before a provider
            // sign-in: the id an attacker could have planted or read.
            context.auth_session.login_user("guest1".to_owned());
            "guest"
        }
        async fn social(context: SessionContext<TestUser, Db>) -> &'static str {
            start_session(&context.auth_session, "member1".to_owned());
            "signed in"
        }
        async fn whoami(context: SessionContext<TestUser, Db>) -> String {
            context.session_user.id
        }

        let app = Router::new()
            .route("/guest", get(guest))
            .route("/social", get(social))
            .route("/whoami", get(whoami))
            .layer(Extension(Arc::clone(&db)))
            .layer(AuthSessionLayer::<TestUser, Db>::new(Some(
                crate::DbPool::from(Arc::clone(&db)),
            )))
            .layer(SessionLayer::new(store));

        let request = |path: &str, session: Option<&str>| {
            let mut request = Request::builder().uri(path);
            if let Some(session) = session {
                request = request.header("cookie", format!("session={session}"));
            }
            request.body(Body::empty()).unwrap()
        };
        let body = |response: axum::response::Response| async move {
            let bytes = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        };

        let guest_response = app.clone().oneshot(request("/guest", None)).await.unwrap();
        let before = set_session_id(&guest_response).expect("the guest got a session");
        assert_eq!(
            body(
                app.clone()
                    .oneshot(request("/whoami", Some(&before)))
                    .await
                    .unwrap()
            )
            .await,
            "guest1"
        );

        let signed_in = app
            .clone()
            .oneshot(request("/social", Some(&before)))
            .await
            .unwrap();
        let after = set_session_id(&signed_in).expect("sign-in sets the session cookie");
        assert_ne!(after, before, "the session id is renewed on sign-in");

        assert_eq!(
            body(
                app.clone()
                    .oneshot(request("/whoami", Some(&after)))
                    .await
                    .unwrap()
            )
            .await,
            "member1"
        );
        assert_eq!(
            body(
                app.clone()
                    .oneshot(request("/whoami", Some(&before)))
                    .await
                    .unwrap()
            )
            .await,
            "",
            "the old id signs nobody in"
        );
    }

    #[test]
    fn the_session_wins_over_a_recalled_link() {
        let session = SessionUser::<TestUser>::signed_in("native", "");
        assert_eq!(
            SignInContext::resolve(&session, Some("linked".into())),
            SignInContext::signed_in("native")
        );
        let anonymous = SessionUser::<TestUser>::anonymous();
        assert_eq!(
            SignInContext::resolve(&anonymous, Some("linked".into())),
            SignInContext::signed_in("linked")
        );
        assert_eq!(
            SignInContext::resolve(&anonymous, None),
            SignInContext::default()
        );
    }
}
