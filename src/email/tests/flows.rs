//! The flows, through the session layers an app runs them behind.

use super::*;

#[derive(serde::Deserialize)]
struct Params {
    email: Option<String>,
    password: Option<String>,
    token: Option<String>,
}

type Context = SessionContext<TestUser, Db>;

fn outcome(result: Result<String, AccountEmailError>) -> String {
    match result {
        Ok(user) => format!("ok:{user}"),
        Err(error) => error.user_message().unwrap_or("fault").to_owned(),
    }
}

async fn sign_in_route(
    context: Context,
    Extension(config): Extension<AccountEmail>,
    Query(params): Query<Params>,
) -> String {
    outcome(
        sign_in(
            &context.db,
            &context.auth_session,
            &config,
            params.email.as_deref().unwrap_or_default(),
            params.password.as_deref().unwrap_or_default(),
        )
        .await,
    )
}

async fn verify_route(context: Context, Query(params): Query<Params>) -> String {
    outcome(
        verify_email(
            &context.db,
            &context.auth_session,
            params.token.as_deref().unwrap_or_default(),
        )
        .await,
    )
}

async fn forgot_route(
    context: Context,
    Extension(config): Extension<AccountEmail>,
    Query(params): Query<Params>,
) -> String {
    outcome(
        request_password_reset::<TestUser, Db>(
            &context.db,
            &config,
            params.email.as_deref().unwrap_or_default(),
        )
        .await
        .map(|()| String::new()),
    )
}

async fn reset_route(
    context: Context,
    Extension(config): Extension<AccountEmail>,
    Query(params): Query<Params>,
) -> String {
    let password = params.password.unwrap_or_default();
    outcome(
        reset_password(
            &context.db,
            &context.auth_session,
            &config,
            params.token.as_deref().unwrap_or_default(),
            &password,
            &password,
        )
        .await,
    )
}

async fn whoami(context: Context) -> String {
    context.session_user.id
}

async fn app(db: &Arc<Surreal<Db>>, config: AccountEmail) -> Router {
    let store = SessionStore::new(
        Some(SurrealSessionPool::new(Arc::clone(db))),
        SessionConfig::default().with_secure(false),
    )
    .await
    .unwrap();

    Router::new()
        .route("/sign_in", get(sign_in_route))
        .route("/verify", get(verify_route))
        .route("/forgot", get(forgot_route))
        .route("/reset", get(reset_route))
        .route("/whoami", get(whoami))
        .layer(Extension(config))
        .layer(Extension(Arc::clone(db)))
        .layer(from_fn_with_state(
            Arc::clone(db),
            enforce_credential_epoch::<TestUser, Db>,
        ))
        .layer(AuthSessionLayer::<TestUser, Db>::new(Some(
            crate::DbPool::from(Arc::clone(db)),
        )))
        .layer(SessionLayer::new(store))
}

/// A browser: keeps the session cookie the app sets.
struct Browser {
    app: Router,
    session: Option<String>,
}

impl Browser {
    fn new(app: &Router) -> Self {
        Self {
            app: app.clone(),
            session: None,
        }
    }

    async fn get(&mut self, uri: &str) -> String {
        let mut request = Request::builder().uri(uri.replace(' ', "%20"));
        if let Some(session) = &self.session {
            request = request.header("cookie", format!("session={session}"));
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        if let Some(session) = response
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookie| cookie.strip_prefix("session="))
            .map(|rest| rest.split(';').next().unwrap_or_default().to_owned())
            .filter(|id| !id.is_empty())
        {
            self.session = Some(session);
        }
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }
}

fn config(mailer: &Mailer) -> AccountEmail {
    AccountEmail::new(
        "Test App",
        &Url::parse("https://app.example.com").unwrap(),
        mailer.clone(),
    )
}

#[tokio::test]
async fn an_unconfirmed_email_cannot_sign_in_until_its_link_is_followed() {
    let db = database().await;
    let mailer = Mailer::memory();
    let app = app(&db, config(&mailer)).await;
    sign_up(&db, "a", "a@example.com").await;
    let mut browser = Browser::new(&app);

    let sign_in = format!("/sign_in?email=A@Example.com&password={PASSWORD}");
    assert_eq!(browser.get(&sign_in).await, EMAIL_NOT_VERIFIED);
    assert_eq!(browser.get("/whoami").await, "", "not signed in");

    let sent = mailer.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "a@example.com");
    assert!(
        sent[0]
            .email
            .text
            .contains("https://app.example.com/verify-email?token=")
    );

    assert_eq!(browser.get(&sign_in).await, EMAIL_NOT_VERIFIED);
    assert_eq!(mailer.sent().len(), 1, "no second email within a minute");

    let token = token_in(&sent[0].email.text);
    assert_eq!(browser.get(&format!("/verify?token={token}")).await, "ok:a");
    assert_eq!(browser.get("/whoami").await, "a", "the link signs in");
    assert_eq!(
        browser.get(&format!("/verify?token={token}")).await,
        INVALID_LINK
    );

    let mut other = Browser::new(&app);
    assert_eq!(other.get(&sign_in).await, "ok:a");
    assert_eq!(other.get("/whoami").await, "a");
}

#[tokio::test]
async fn a_wrong_password_and_an_unknown_email_read_the_same() {
    let db = database().await;
    let mailer = Mailer::memory();
    let app = app(&db, config(&mailer)).await;
    sign_up(&db, "a", "a@example.com").await;
    let mut browser = Browser::new(&app);

    assert_eq!(
        browser
            .get("/sign_in?email=a@example.com&password=wrong-password")
            .await,
        INVALID_CREDENTIALS
    );
    assert_eq!(
        browser
            .get("/sign_in?email=nobody@example.com&password=wrong-password")
            .await,
        INVALID_CREDENTIALS
    );
    assert!(mailer.sent().is_empty(), "a wrong password sends nothing");

    assert_eq!(browser.get("/forgot?email=nobody@example.com").await, "ok:");
    assert!(mailer.sent().is_empty());
    assert_eq!(
        browser.get("/forgot?email=not-an-email").await,
        INVALID_EMAIL
    );
}

#[tokio::test]
async fn a_reset_signs_every_other_device_out() {
    let db = database().await;
    let mailer = Mailer::memory();
    let app = app(&db, config(&mailer)).await;
    sign_up(&db, "a", "a@example.com").await;
    db.query("UPDATE user:a SET email_verified = true")
        .await
        .unwrap()
        .check()
        .unwrap();

    let old_sign_in = format!("/sign_in?email=a@example.com&password={PASSWORD}");
    let mut phone = Browser::new(&app);
    assert_eq!(phone.get(&old_sign_in).await, "ok:a");
    assert_eq!(phone.get("/whoami").await, "a");

    let mut laptop = Browser::new(&app);
    assert_eq!(laptop.get("/forgot?email=a@example.com").await, "ok:");
    let sent = mailer.sent();
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0]
            .email
            .text
            .contains("https://app.example.com/reset-password?token=")
    );
    let token = token_in(&sent[0].email.text);

    assert_eq!(
        laptop
            .get(&format!("/reset?token={token}&password=short"))
            .await,
        crate::credentials::INVALID_PASSWORD_LENGTH
    );
    assert!(
        reset_link_is_live(&db, &token).await.unwrap(),
        "still usable"
    );
    assert_eq!(
        laptop
            .get(&format!("/reset?token={token}&password=new-password"))
            .await,
        "ok:a"
    );
    assert_eq!(laptop.get("/whoami").await, "a", "the reset signs in");
    assert_eq!(laptop.get("/whoami").await, "a", "and stays signed in");

    assert_eq!(phone.get("/whoami").await, "", "the old session is over");

    let notice = &mailer.sent()[1];
    assert_eq!(notice.email.subject, "Your Test App password was changed");

    assert_eq!(phone.get(&old_sign_in).await, INVALID_CREDENTIALS);
    assert_eq!(
        phone
            .get("/sign_in?email=a@example.com&password=new-password")
            .await,
        "ok:a"
    );
    assert_eq!(phone.get("/whoami").await, "a");
    assert_eq!(
        laptop
            .get(&format!("/reset?token={token}&password=other-password"))
            .await,
        INVALID_LINK,
        "a reset link works once"
    );
}

#[tokio::test]
async fn without_a_mailer_confirmed_accounts_still_sign_in() {
    let db = database().await;
    let app = app(&db, config(&Mailer::unavailable())).await;
    sign_up(&db, "confirmed", "confirmed@example.com").await;
    sign_up(&db, "pending", "pending@example.com").await;
    db.query("UPDATE user:confirmed SET email_verified = true")
        .await
        .unwrap()
        .check()
        .unwrap();
    let mut browser = Browser::new(&app);

    assert_eq!(
        browser
            .get(&format!(
                "/sign_in?email=pending@example.com&password={PASSWORD}"
            ))
            .await,
        "fault",
        "an unconfirmed account cannot be told a link is on its way"
    );
    assert_eq!(
        browser
            .get(&format!(
                "/sign_in?email=confirmed@example.com&password={PASSWORD}"
            ))
            .await,
        "ok:confirmed"
    );
}

#[tokio::test]
async fn an_account_a_provider_made_keeps_its_email() {
    let db = database().await;
    // As Google sign-in creates one in apps that never set `email_verified`
    // on provider accounts: an email, no password.
    db.query(
        "CREATE user:google SET display_name = 'Google', email = 'g@example.com', \
         google_id = 'sub', email_verified = false",
    )
    .await
    .unwrap()
    .check()
    .unwrap();

    assert!(
        !release_unconfirmed_email::<TestUser, Db>(&db, "g@example.com")
            .await
            .unwrap()
    );
    let email: Option<String> = db
        .query("RETURN user:google.email")
        .await
        .unwrap()
        .take(0)
        .unwrap();
    assert_eq!(email.as_deref(), Some("g@example.com"));
}

#[tokio::test]
async fn a_provider_sign_in_frees_an_address_nobody_confirmed() {
    let db = database().await;
    let mailer = Mailer::memory();
    let app = app(&db, config(&mailer)).await;
    sign_up(&db, "squatter", "owner@example.com").await;
    sign_up(&db, "confirmed", "kept@example.com").await;
    db.query("UPDATE user:confirmed SET email_verified = true")
        .await
        .unwrap()
        .check()
        .unwrap();

    // The squatter tries to sign in, which mails a link to the real owner.
    let mut squatter = Browser::new(&app);
    let squat = format!("/sign_in?email=owner@example.com&password={PASSWORD}");
    assert_eq!(squatter.get(&squat).await, EMAIL_NOT_VERIFIED);
    let link = token_in(&mailer.sent()[0].email.text);

    assert!(
        release_unconfirmed_email::<TestUser, Db>(&db, " Owner@Example.com ")
            .await
            .unwrap()
    );
    assert!(
        !release_unconfirmed_email::<TestUser, Db>(&db, "kept@example.com")
            .await
            .unwrap(),
        "a confirmed address stays with its account"
    );
    assert!(
        !release_unconfirmed_email::<TestUser, Db>(&db, "nobody@example.com")
            .await
            .unwrap()
    );

    let released: Option<serde_json::Value> = db
        .query("RETURN { email: user:squatter.email, hash: user:squatter.password_hash, kept: user:confirmed.email }")
        .await
        .unwrap()
        .take(0)
        .unwrap();
    let released = released.unwrap();
    assert!(released["email"].is_null(), "{released}");
    assert!(
        released["hash"].is_null(),
        "the squatter's password is gone"
    );
    assert_eq!(released["kept"], "kept@example.com");

    assert_eq!(
        squatter.get(&squat).await,
        INVALID_CREDENTIALS,
        "the squatter can no longer use the address"
    );
    assert_eq!(
        squatter.get(&format!("/verify?token={link}")).await,
        INVALID_LINK,
        "and the link it caused is dead"
    );
}

#[test]
fn links_can_point_at_the_apps_own_pages() {
    let config = config(&Mailer::memory()).with_pages("/account/recover", "/account/recover");
    assert_eq!(
        config.link(TokenKind::Verify, "abc"),
        "https://app.example.com/account/recover?token=abc"
    );
    assert_eq!(
        config.link(TokenKind::Reset, "abc"),
        "https://app.example.com/account/recover?token=abc"
    );
}
