//! Email verification and password reset for email-and-password accounts.
//!
//! g3-auth sends the mail, keeps the single-use links, checks a password
//! and refuses an unconfirmed email. The app keeps its server functions,
//! its sign-up (which creates its own user row) and its screens, and calls
//! these from them.
//!
//! # The account fields
//!
//! These work on [`AuthUser::TABLE`] and expect, beside the app's own:
//!
//! ```surql
//! DEFINE FIELD IF NOT EXISTS email ON user TYPE option<string>;
//! DEFINE FIELD IF NOT EXISTS password_hash ON user TYPE option<string>;
//! DEFINE FIELD IF NOT EXISTS email_verified ON user TYPE bool DEFAULT false;
//! DEFINE FIELD IF NOT EXISTS session_epoch ON user TYPE int DEFAULT 0;
//! ```
//!
//! `email` is stored [normalized](crate::credentials::normalize_email). Load
//! [`ACCOUNT_TOKEN_SCHEMA`](crate::ACCOUNT_TOKEN_SCHEMA) beside the sessions
//! schema.
//!
//! An app adopting this with existing password accounts leaves them
//! unconfirmed. Nobody is locked out: the next [`sign_in`] sends each a link,
//! so mail has to work before the release. Do not mark them confirmed. Nobody
//! proved those addresses, and one that someone else typed in would keep its
//! owner out of Google and Apple sign-in, because
//! [`release_unconfirmed_email`] never touches a confirmed account.
//!
//! # The flows
//!
//! - **Sign-up**: the app validates ([`validate_signup`]), creates the row
//!   with `email_verified = false` and *does not sign in*, then calls
//!   [`send_verification`] and shows [`CHECK_YOUR_EMAIL`].
//! - **Sign-in**: [`sign_in`] checks the password and signs in only a
//!   confirmed email. An unconfirmed one gets
//!   [`AccountEmailError::Unverified`] and a fresh link (one a minute at
//!   most), so there is no separate "resend" endpoint to abuse.
//! - **The verification link** opens the app's verify page, which calls
//!   [`verify_email`]: the email is confirmed and the visitor signed in.
//! - **Forgot password**: [`request_password_reset`] mails a link if the
//!   account exists and answers the same either way
//!   ([`RESET_EMAIL_SENT`]).
//! - **The reset link** opens the app's reset page; [`reset_link_is_live`]
//!   lets it say so before asking for a password, and [`reset_password`]
//!   sets it, confirms the email, signs every other session out, signs this
//!   one in and sends a "your password was changed" notice.
//!
//! - **Google and Apple**: before a provider sign-in attaches a verified
//!   email or creates an account with it, call
//!   [`release_unconfirmed_email`], so an address someone else claimed and
//!   never confirmed does not lock its owner out.
//!
//! The endpoints behind these are `#[g3_auth::public]` (the visitor is not
//! signed in) and belong under [`rate_limit`](crate::rate_limit) limits.
//!
//! # Other devices
//!
//! A reset moves the account's `session_epoch` on. Layer
//! [`enforce_credential_epoch`] so sessions that signed in before it are
//! signed out on their next request.
//!
//! # Deleting an account
//!
//! Delete its links with it: `DELETE account_token WHERE owner = $account`.
//!
//! [`validate_signup`]: crate::credentials::validate_signup
//! [`CHECK_YOUR_EMAIL`]: crate::credentials::CHECK_YOUR_EMAIL
//! [`RESET_EMAIL_SENT`]: crate::credentials::RESET_EMAIL_SENT

mod epoch;
mod mailer;
pub mod messages;
mod tokens;

use std::{fmt, sync::OnceLock};

use surrealdb::{Connection, Surreal};
use surrealdb_types::{RecordId, SurrealValue, Table, ToSql};
use url::Url;

pub use epoch::enforce_credential_epoch;
#[cfg(test)]
pub(crate) use epoch::start_session;
pub use mailer::{Mailer, MailerError, OutgoingEmail, SentEmail};
pub use tokens::TokenKind;

use crate::{
    AuthUser, RequestSession,
    credentials::{
        EMAIL_NOT_VERIFIED, INVALID_CREDENTIALS, INVALID_EMAIL, INVALID_LINK,
        PASSWORDS_DO_NOT_MATCH, normalize_email, validate_email, validate_password,
    },
    traced::Traced,
};

/// The app's name and pages for account email, and the mailer that sends it.
/// Build one at startup and share it (it is cheap to clone).
#[derive(Clone, Debug)]
pub struct AccountEmail {
    app_name: String,
    verify_page: Url,
    reset_page: Url,
    mailer: Mailer,
}

impl AccountEmail {
    /// Links point at `/verify-email` and `/reset-password` under `origin`
    /// (the app's public address, such as `https://app.example.com`), with
    /// the token in a `token` query parameter. Messages are signed
    /// `app_name`.
    ///
    /// # Panics
    ///
    /// If `origin` cannot hold a path (a `mailto:` or `data:` URL).
    pub fn new(app_name: impl Into<String>, origin: &Url, mailer: Mailer) -> Self {
        Self {
            app_name: app_name.into(),
            verify_page: page(origin, "/verify-email"),
            reset_page: page(origin, "/reset-password"),
            mailer,
        }
    }

    /// Links open these paths instead (both may be the same page).
    ///
    /// # Panics
    ///
    /// As [`AccountEmail::new`].
    #[must_use]
    pub fn with_pages(mut self, verify_path: &str, reset_path: &str) -> Self {
        self.verify_page = page(&self.verify_page, verify_path);
        self.reset_page = page(&self.reset_page, reset_path);
        self
    }

    /// The mailer, for an app's own messages.
    pub fn mailer(&self) -> &Mailer {
        &self.mailer
    }

    fn link(&self, kind: TokenKind, token: &str) -> String {
        let mut link = match kind {
            TokenKind::Verify => self.verify_page.clone(),
            TokenKind::Reset => self.reset_page.clone(),
        };
        link.query_pairs_mut().clear().append_pair("token", token);
        link.into()
    }
}

fn page(base: &Url, path: &str) -> Url {
    base.join(path)
        .unwrap_or_else(|error| panic!("{base} cannot hold the path {path}: {error}"))
}

/// Why an account email operation did not succeed.
#[derive(Debug)]
#[non_exhaustive]
pub enum AccountEmailError {
    /// The email is not an address.
    InvalidEmail,
    /// Unknown email or wrong password; deliberately one case.
    InvalidCredentials,
    /// The password was right, but the email is not confirmed. A new link
    /// was sent unless one went out in the last minute.
    Unverified,
    /// The link is unknown, used or expired.
    InvalidLink,
    /// The new password breaks a [credential rule](crate::credentials).
    InvalidPassword(&'static str),
    /// A server fault. Log it; tell the visitor only that something failed.
    Database(surrealdb::Error),
    /// The mail could not be sent. Log it; tell the visitor only that
    /// something failed.
    Mail(MailerError),
}

impl AccountEmailError {
    /// What to show the visitor, from [`credentials`](crate::credentials);
    /// `None` for a server fault, which should be shown as a generic error.
    pub fn user_message(&self) -> Option<&'static str> {
        match self {
            Self::InvalidEmail => Some(INVALID_EMAIL),
            Self::InvalidCredentials => Some(INVALID_CREDENTIALS),
            Self::Unverified => Some(EMAIL_NOT_VERIFIED),
            Self::InvalidLink => Some(INVALID_LINK),
            Self::InvalidPassword(message) => Some(message),
            Self::Database(_) | Self::Mail(_) => None,
        }
    }
}

impl fmt::Display for AccountEmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(f, "database: {error}"),
            Self::Mail(error) => error.fmt(f),
            other => f.write_str(other.user_message().unwrap_or_default()),
        }
    }
}

impl std::error::Error for AccountEmailError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Mail(error) => Some(error),
            _ => None,
        }
    }
}

impl From<surrealdb::Error> for AccountEmailError {
    fn from(error: surrealdb::Error) -> Self {
        Self::Database(error)
    }
}

impl From<MailerError> for AccountEmailError {
    fn from(error: MailerError) -> Self {
        Self::Mail(error)
    }
}

#[derive(SurrealValue)]
struct PasswordAccount {
    id: RecordId,
    email: Option<String>,
    password_hash: Option<String>,
    email_verified: Option<bool>,
    session_epoch: Option<i64>,
}

/// The account with `email` (already normalized), passing
/// [`AuthUser::FILTER`].
async fn find_by_email<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    email: &str,
) -> surrealdb::Result<Option<PasswordAccount>> {
    let filter = U::FILTER
        .map(|filter| format!(" AND ({filter})"))
        .unwrap_or_default();
    db.query(format!(
        "SELECT id, email, password_hash, email_verified, session_epoch FROM $table \
         WHERE email = $email{filter} LIMIT 1"
    ))
    .bind(("table", Table::from(U::TABLE)))
    .bind(("email", email.to_owned()))
    .traced("auth.email.find_by_email")
    .await?
    .check()?
    .take(0)
}

/// A hash to compare against when no account matched, so a wrong email
/// costs as long as a wrong password and timing does not reveal which
/// emails have accounts.
static DECOY_HASH: OnceLock<String> = OnceLock::new();

async fn password_matches<C: Connection>(
    db: &Surreal<C>,
    hash: Option<String>,
    password: &str,
) -> surrealdb::Result<bool> {
    let (hash, real) = match hash {
        Some(hash) => (hash, true),
        None => {
            let decoy = match DECOY_HASH.get() {
                Some(decoy) => decoy.clone(),
                None => {
                    let decoy: Option<String> = db
                        .query("RETURN crypto::argon2::generate(rand::string(32));")
                        .traced("auth.email.password_matches.decoy")
                        .await?
                        .check()?
                        .take(0)?;
                    let decoy = decoy.unwrap_or_default();
                    DECOY_HASH.get_or_init(|| decoy).clone()
                }
            };
            (decoy, false)
        }
    };
    let matches: Option<bool> = db
        .query("RETURN crypto::argon2::compare($hash, $password);")
        .bind(("hash", hash))
        .bind(("password", password.to_owned()))
        .traced("auth.email.password_matches.compare")
        .await?
        .check()?
        .take(0)?;
    Ok(real && matches.unwrap_or(false))
}

async fn send_link<C: Connection>(
    db: &Surreal<C>,
    config: &AccountEmail,
    owner: &RecordId,
    to: &str,
    kind: TokenKind,
) -> Result<(), AccountEmailError> {
    let Some(token) = tokens::issue(db, owner, kind).await? else {
        return Ok(());
    };
    let link = config.link(kind, &token);
    let email = match kind {
        TokenKind::Verify => messages::verify_email(&config.app_name, &link),
        TokenKind::Reset => messages::password_reset(&config.app_name, &link),
    };
    config.mailer.send(to, email).await?;
    Ok(())
}

/// Signs in with an email and password, and returns the account's record
/// key (what the session stores). Refuses an unconfirmed email with
/// [`AccountEmailError::Unverified`], mailing a fresh link.
///
/// # Errors
///
/// [`InvalidCredentials`](AccountEmailError::InvalidCredentials) for an
/// unknown email, a wrong password or an account without one (it signs in
/// with Google or Apple; the app may check for that first and say so);
/// [`Unverified`](AccountEmailError::Unverified); a database or mail fault.
pub async fn sign_in<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    auth_session: &RequestSession<U, C>,
    config: &AccountEmail,
    email: &str,
    password: &str,
) -> Result<String, AccountEmailError> {
    let email = normalize_email(email);
    if validate_email(&email).is_err() || validate_password(password).is_err() {
        return Err(AccountEmailError::InvalidCredentials);
    }

    let account = find_by_email::<U, C>(db, &email).await?;
    let hash = account
        .as_ref()
        .and_then(|account| account.password_hash.clone());
    if !password_matches(db, hash, password).await? {
        return Err(AccountEmailError::InvalidCredentials);
    }
    let account = account.ok_or(AccountEmailError::InvalidCredentials)?;

    if account.email_verified != Some(true) {
        send_link(db, config, &account.id, &email, TokenKind::Verify).await?;
        return Err(AccountEmailError::Unverified);
    }

    let user_key = account.id.key.to_sql();
    epoch::start_session(
        auth_session,
        user_key.clone(),
        account.session_epoch.unwrap_or(0),
    );
    Ok(user_key)
}

/// Mails `account` a link to confirm its email, unless it is already
/// confirmed, has no email, or was sent one in the last minute. Call it
/// after creating an account (and when an app lets a signed-in account ask
/// again).
///
/// # Errors
///
/// A database or mail fault.
pub async fn send_verification<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    config: &AccountEmail,
    account: &RecordId,
) -> Result<(), AccountEmailError> {
    #[derive(SurrealValue)]
    struct Unconfirmed {
        email: Option<String>,
        email_verified: Option<bool>,
    }

    let found: Option<Unconfirmed> = db
        .query("SELECT email, email_verified FROM $account")
        .bind(("account", account.clone()))
        .traced("auth.email.send_verification")
        .await?
        .check()?
        .take(0)?;
    match found {
        Some(Unconfirmed {
            email: Some(email),
            email_verified,
        }) if email_verified != Some(true) => {
            send_link(db, config, account, &email, TokenKind::Verify).await
        }
        _ => Ok(()),
    }
}

/// Mails a password-reset link if an account uses `email`. Succeeds the same
/// whether or not one does; show [`RESET_EMAIL_SENT`](crate::credentials::RESET_EMAIL_SENT).
///
/// An account that signs in with Google or Apple gets one too: following it
/// proves the inbox and adds a password.
///
/// # Errors
///
/// [`InvalidEmail`](AccountEmailError::InvalidEmail), or a database or mail
/// fault.
pub async fn request_password_reset<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    config: &AccountEmail,
    email: &str,
) -> Result<(), AccountEmailError> {
    let email = normalize_email(email);
    validate_email(&email).map_err(|_| AccountEmailError::InvalidEmail)?;

    match find_by_email::<U, C>(db, &email).await? {
        Some(account) => send_link(db, config, &account.id, &email, TokenKind::Reset).await,
        None => Ok(()),
    }
}

/// Confirms the email a verification link was sent to and signs its
/// account in. Returns the account's record key.
///
/// # Errors
///
/// [`InvalidLink`](AccountEmailError::InvalidLink), or a database fault.
pub async fn verify_email<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    auth_session: &RequestSession<U, C>,
    token: &str,
) -> Result<String, AccountEmailError> {
    let redeemed = tokens::redeem(db, token, TokenKind::Verify, None)
        .await?
        .ok_or(AccountEmailError::InvalidLink)?;
    let user_key = redeemed.owner.key.to_sql();
    epoch::start_session(auth_session, user_key.clone(), redeemed.session_epoch);
    Ok(user_key)
}

/// Frees `email` from an account that claimed it but never confirmed it, so
/// a Google or Apple sign-in that proved the address can use it. Call it
/// from the app's provider sign-in, only when the provider says the email
/// is verified, before attaching the email to a guest or creating an
/// account with it. Returns whether an account let go of it.
///
/// Without this, anyone could sign up with someone else's address and,
/// by never confirming it, keep its owner from signing in with Google or
/// Apple: emails are unique.
///
/// Only a password claim counts: an account with a `password_hash` and no
/// confirmed email, which is what a sign-up (or a guest saving an email)
/// leaves until its link is followed. An account a provider created has no
/// password, so it keeps its email even where the app never set
/// `email_verified` on it; a confirmed account is never touched.
///
/// The released account keeps its row and data (a guest who saved an
/// address it never confirmed is still that guest) but loses the email,
/// its password and its links. A password set by whoever claimed the address
/// must not survive into an account its real owner may later reach.
///
/// # Errors
///
/// A database fault.
pub async fn release_unconfirmed_email<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    email: &str,
) -> Result<bool, AccountEmailError> {
    let email = normalize_email(email);
    if validate_email(&email).is_err() {
        return Ok(false);
    }
    let filter = U::FILTER
        .map(|filter| format!(" AND ({filter})"))
        .unwrap_or_default();
    let mut response = db
        .query(format!(
            "BEGIN TRANSACTION;
             LET $released = (UPDATE $table
                 SET email = NONE, password_hash = NONE, email_verified = false
                 WHERE email = $email AND password_hash != NONE AND email_verified != true{filter}
                 RETURN VALUE id);
             IF array::len($released) > 0 {{
                 DELETE account_token WHERE owner IN $released;
             }};
             RETURN array::len($released) > 0;
             COMMIT TRANSACTION;"
        ))
        .bind(("table", Table::from(U::TABLE)))
        .bind(("email", email))
        .traced("auth.email.release_unconfirmed_email")
        .await?
        .check()?;
    // BEGIN and COMMIT count as statements; the RETURN is just before COMMIT.
    let last = response.num_statements() - 2;
    Ok(response.take::<Option<bool>>(last)?.unwrap_or(false))
}

/// Whether `token` is a reset link that still works, so the reset page can
/// say it has expired before asking for a new password.
///
/// # Errors
///
/// A database fault.
pub async fn reset_link_is_live<C: Connection>(
    db: &Surreal<C>,
    token: &str,
) -> Result<bool, AccountEmailError> {
    Ok(tokens::is_live(db, token, TokenKind::Reset).await?)
}

/// Sets a new password from a reset link: confirms the email, signs out
/// every other session (see [`enforce_credential_epoch`]), signs this one
/// in and mails a notice that the password changed. Returns the account's
/// record key.
///
/// # Errors
///
/// [`InvalidPassword`](AccountEmailError::InvalidPassword),
/// [`InvalidLink`](AccountEmailError::InvalidLink), or a database fault. A
/// notice that cannot be sent is logged, not returned: the password has
/// changed by then.
pub async fn reset_password<U: AuthUser, C: Connection>(
    db: &Surreal<C>,
    auth_session: &RequestSession<U, C>,
    config: &AccountEmail,
    token: &str,
    password: &str,
    confirmation: &str,
) -> Result<String, AccountEmailError> {
    validate_password(password).map_err(AccountEmailError::InvalidPassword)?;
    if password != confirmation {
        return Err(AccountEmailError::InvalidPassword(PASSWORDS_DO_NOT_MATCH));
    }

    let redeemed = tokens::redeem(db, token, TokenKind::Reset, Some(password.to_owned()))
        .await?
        .ok_or(AccountEmailError::InvalidLink)?;
    let user_key = redeemed.owner.key.to_sql();
    epoch::start_session(auth_session, user_key.clone(), redeemed.session_epoch);

    if let Some(email) = redeemed.email
        && let Err(error) = config
            .mailer
            .send(&email, messages::password_changed(&config.app_name))
            .await
    {
        tracing::warn!(%error, "the password-changed notice was not sent");
    }
    Ok(user_key)
}

#[cfg(test)]
mod tests;
