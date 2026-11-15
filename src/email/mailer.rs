//! Delivering a message: Resend or SMTP in production, the log in development, memory
//! in tests.

use std::{
    fmt,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, MultiPart},
    transport::smtp::authentication::Credentials,
};
use resend_rs::{ConfigBuilder, Resend, types::CreateEmailBaseOptions};

/// One message, in plain text and HTML.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingEmail {
    /// The subject line.
    pub subject: String,
    /// The plain-text body, for clients that do not render HTML.
    pub text: String,
    /// The HTML body.
    pub html: String,
}

/// A message a [`Mailer::memory`] mailer kept instead of sending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentEmail {
    /// The recipient's address.
    pub to: String,
    /// What was sent.
    pub email: OutgoingEmail,
}

/// Why a message was not sent.
#[derive(Debug)]
#[non_exhaustive]
pub enum MailerError {
    /// Neither Resend nor SMTP is configured in a release build. A debug build
    /// logs messages instead.
    NotConfigured,
    /// An environment variable or address is malformed. The message names it.
    Config(String),
    /// The email provider refused the message or could not be reached.
    Delivery(String),
}

impl fmt::Display for MailerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured => {
                f.write_str("email delivery is not configured (set RESEND_API_KEY and RESEND_FROM)")
            }
            Self::Config(message) => write!(f, "email configuration: {message}"),
            Self::Delivery(message) => write!(f, "email delivery failed: {message}"),
        }
    }
}

impl std::error::Error for MailerError {}

#[derive(Clone)]
enum Transport {
    Resend(Resend),
    Smtp(AsyncSmtpTransport<Tokio1Executor>),
    Log,
    Memory(Arc<Mutex<Vec<SentEmail>>>),
    Unavailable,
}

struct Inner {
    transport: Transport,
    from: Mailbox,
    reply_to: Option<Mailbox>,
}

/// Sends account email. Cheap to clone; build one at startup.
#[derive(Clone)]
pub struct Mailer(Arc<Inner>);

impl fmt::Debug for Mailer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let transport = match self.0.transport {
            Transport::Resend(_) => "resend",
            Transport::Smtp(_) => "smtp",
            Transport::Log => "log",
            Transport::Memory(_) => "memory",
            Transport::Unavailable => "unavailable",
        };
        f.debug_struct("Mailer")
            .field("transport", &transport)
            .field("from", &self.0.from.to_string())
            .finish()
    }
}

/// Where a debug build without email delivery says its messages come from.
const DEVELOPMENT_FROM: &str = "Development <dev@localhost>";

impl Mailer {
    /// Reads email settings from the environment. Resend uses its official
    /// Rust SDK over HTTPS when `RESEND_API_KEY` is set, with `RESEND_FROM`
    /// (a verified sender) and optional `RESEND_REPLY_TO`. `SMTP_FROM` and
    /// `SMTP_REPLY_TO` remain aliases for existing deployments.
    ///
    /// Existing `SMTP_HOST=smtp.resend.com` settings also use the SDK, taking
    /// the API key from `SMTP_PASSWORD`. Other SMTP hosts keep using SMTP:
    ///
    /// | Variable | |
    /// | --- | --- |
    /// | `SMTP_HOST` | The provider's SMTP host |
    /// | `SMTP_PORT` | `587` (STARTTLS, the default) or `465` (TLS from the start) |
    /// | `SMTP_USERNAME` | The provider's SMTP username |
    /// | `SMTP_PASSWORD` | The provider's SMTP password |
    /// | `SMTP_FROM` | `App Name <noreply@mail.example.com>`, on a domain the provider has verified |
    /// | `SMTP_REPLY_TO` | Optional: where a reply goes, such as a support inbox |
    ///
    /// Without `RESEND_API_KEY` or `SMTP_HOST`, a debug build logs each message (links included)
    /// instead of sending it, so sign-up works locally; a release build
    /// refuses with [`MailerError::NotConfigured`] rather than pretend.
    ///
    /// # Errors
    ///
    /// When delivery is not configured in a release build, or a setting is
    /// malformed.
    pub fn from_env() -> Result<Self, MailerError> {
        Self::from_settings(|name| std::env::var(name).ok())
    }

    fn from_settings(get: impl Fn(&str) -> Option<String>) -> Result<Self, MailerError> {
        let var = |name: &str| get(name).filter(|value| !value.trim().is_empty());
        let host = var("SMTP_HOST");
        let resend_key = var("RESEND_API_KEY").or_else(|| {
            host.as_deref()
                .filter(|host| host.trim().eq_ignore_ascii_case("smtp.resend.com"))
                .and_then(|_| var("SMTP_PASSWORD"))
        });
        if let Some(api_key) = resend_key {
            let from = var("RESEND_FROM")
                .or_else(|| var("SMTP_FROM"))
                .ok_or_else(|| MailerError::Config("RESEND_FROM is not set".to_owned()))?;
            let mut mailer = Self::resend(&api_key, &from)?;
            if let Some(reply_to) = var("RESEND_REPLY_TO").or_else(|| var("SMTP_REPLY_TO")) {
                mailer = mailer.with_reply_to(&reply_to)?;
            }
            return Ok(mailer);
        }

        let Some(host) = host else {
            if cfg!(debug_assertions) {
                let from = var("RESEND_FROM")
                    .or_else(|| var("SMTP_FROM"))
                    .unwrap_or_else(|| DEVELOPMENT_FROM.to_owned());
                return Self::log(&from);
            }
            return Err(MailerError::NotConfigured);
        };

        let from = var("SMTP_FROM")
            .ok_or_else(|| MailerError::Config("SMTP_FROM is not set".to_owned()))?;
        let port = match var("SMTP_PORT") {
            Some(port) => port
                .trim()
                .parse::<u16>()
                .map_err(|_| MailerError::Config(format!("SMTP_PORT is not a port: {port}")))?,
            None => 587,
        };
        let credentials = var("SMTP_USERNAME")
            .map(|username| Credentials::new(username, var("SMTP_PASSWORD").unwrap_or_default()));

        let mut mailer = Self::smtp(&host, port, credentials, &from)?;
        if let Some(reply_to) = var("SMTP_REPLY_TO") {
            mailer = mailer.with_reply_to(&reply_to)?;
        }
        Ok(mailer)
    }

    /// Sends through Resend's official SDK. Build once and clone the mailer
    /// so the SDK's connection pool and rate limiter are shared.
    ///
    /// # Errors
    ///
    /// When the API key is empty, the sender is malformed, or the SDK's
    /// `RESEND_BASE_URL` or `RESEND_RATE_LIMIT` setting is invalid.
    pub fn resend(api_key: &str, from: &str) -> Result<Self, MailerError> {
        if api_key.trim().is_empty() {
            return Err(MailerError::Config("RESEND_API_KEY is empty".to_owned()));
        }
        // Validate the SDK's environment overrides rather than letting it panic.
        if let Ok(limit) = std::env::var("RESEND_RATE_LIMIT")
            && !limit.parse::<u32>().is_ok_and(|limit| limit > 0)
        {
            return Err(MailerError::Config(
                "RESEND_RATE_LIMIT must be a positive u32".to_owned(),
            ));
        }
        let base_url = std::env::var("RESEND_BASE_URL")
            .unwrap_or_else(|_| "https://api.resend.com".to_owned())
            .parse::<url::Url>()
            .map_err(|_| MailerError::Config("RESEND_BASE_URL is not a URL".to_owned()))?;
        let client = Resend::with_config(ConfigBuilder::new(api_key).base_url(base_url).build());
        Self::with_transport(Transport::Resend(client), from)
    }

    /// Sends through `host`: TLS from the start on port 465, STARTTLS on
    /// any other.
    ///
    /// # Errors
    ///
    /// When `from` is not an address or the host cannot be resolved into a
    /// TLS configuration.
    pub fn smtp(
        host: &str,
        port: u16,
        credentials: Option<Credentials>,
        from: &str,
    ) -> Result<Self, MailerError> {
        let builder = if port == 465 {
            AsyncSmtpTransport::<Tokio1Executor>::relay(host)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
        }
        .map_err(|error| MailerError::Config(format!("SMTP_HOST {host}: {error}")))?
        .port(port)
        .timeout(Some(Duration::from_secs(15)));
        let builder = match credentials {
            Some(credentials) => builder.credentials(credentials),
            None => builder,
        };
        Self::with_transport(Transport::Smtp(builder.build()), from)
    }

    /// Logs each message (at `info`) instead of sending it. For development:
    /// the log then holds working sign-in links.
    ///
    /// # Errors
    ///
    /// When `from` is not an address.
    pub fn log(from: &str) -> Result<Self, MailerError> {
        Self::with_transport(Transport::Log, from)
    }

    /// Sends nothing: every [`send`](Mailer::send) fails with
    /// [`MailerError::NotConfigured`]. For a server that starts without
    /// SMTP, so an [`AccountEmail`](super::AccountEmail) can still be built
    /// and confirmed accounts still sign in; only the flows that mail
    /// (sign-up, an unconfirmed sign-in, a reset) fail.
    ///
    /// ```ignore
    /// let mailer = Mailer::from_env().unwrap_or_else(|error| {
    ///     tracing::error!(%error, "account email is off");
    ///     Mailer::unavailable()
    /// });
    /// ```
    pub fn unavailable() -> Self {
        Self::with_transport(Transport::Unavailable, "Unavailable <noreply@localhost>")
            .expect("the placeholder sender is an address")
    }

    /// Keeps each message in memory, for tests to read with [`Mailer::sent`].
    pub fn memory() -> Self {
        Self::with_transport(Transport::Memory(Arc::default()), "Test <test@example.com>")
            .expect("the test sender is an address")
    }

    /// Replies go to `reply_to` instead of the sending address.
    ///
    /// # Errors
    ///
    /// When `reply_to` is not an address.
    pub fn with_reply_to(self, reply_to: &str) -> Result<Self, MailerError> {
        Ok(Self(Arc::new(Inner {
            transport: self.0.transport.clone(),
            from: self.0.from.clone(),
            reply_to: Some(parse_mailbox("reply-to", reply_to)?),
        })))
    }

    fn with_transport(transport: Transport, from: &str) -> Result<Self, MailerError> {
        Ok(Self(Arc::new(Inner {
            transport,
            from: parse_mailbox("sender", from)?,
            reply_to: None,
        })))
    }

    /// What a [`Mailer::memory`] mailer has kept, oldest first. Empty for
    /// the others.
    pub fn sent(&self) -> Vec<SentEmail> {
        match &self.0.transport {
            Transport::Memory(sent) => sent.lock().unwrap_or_else(PoisonError::into_inner).clone(),
            _ => Vec::new(),
        }
    }

    /// Sends `email` to `to`.
    ///
    /// # Errors
    ///
    /// When `to` is not an address, or the provider refuses or cannot be
    /// reached (within 15 seconds, including the SDK rate-limit wait).
    pub async fn send(&self, to: &str, email: OutgoingEmail) -> Result<(), MailerError> {
        let recipient: Mailbox = to
            .parse()
            .map_err(|_| MailerError::Delivery("the recipient is not an address".to_owned()))?;

        match &self.0.transport {
            Transport::Unavailable => Err(MailerError::NotConfigured),
            Transport::Memory(sent) => {
                sent.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(SentEmail {
                        to: to.to_owned(),
                        email,
                    });
                Ok(())
            }
            Transport::Log => {
                tracing::info!(
                    to,
                    subject = email.subject,
                    "email not sent (email delivery is unconfigured in this debug build):\n{}",
                    email.text
                );
                Ok(())
            }
            Transport::Resend(client) => {
                let mut message = CreateEmailBaseOptions::new(
                    self.0.from.to_string(),
                    [recipient.to_string()],
                    email.subject,
                )
                .with_text(&email.text)
                .with_html(&email.html);
                if let Some(reply_to) = &self.0.reply_to {
                    message = message.with_reply(&reply_to.to_string());
                }
                tokio::time::timeout(Duration::from_secs(15), client.emails.send(message))
                    .await
                    .map_err(|_| {
                        MailerError::Delivery("Resend timed out after 15 seconds".to_owned())
                    })?
                    .map(|_| ())
                    .map_err(|error| MailerError::Delivery(error.to_string()))
            }
            Transport::Smtp(transport) => {
                let mut builder = Message::builder()
                    .from(self.0.from.clone())
                    .to(recipient)
                    .subject(email.subject);
                if let Some(reply_to) = &self.0.reply_to {
                    builder = builder.reply_to(reply_to.clone());
                }
                let message = builder
                    .multipart(MultiPart::alternative_plain_html(email.text, email.html))
                    .map_err(|error| MailerError::Delivery(error.to_string()))?;
                transport
                    .send(message)
                    .await
                    .map(|_| ())
                    .map_err(|error| MailerError::Delivery(error.to_string()))
            }
        }
    }
}

fn parse_mailbox(name: &str, value: &str) -> Result<Mailbox, MailerError> {
    value
        .trim()
        .parse()
        .map_err(|_| MailerError::Config(format!("{name} is not an address: {value}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(values: &[(&str, &str)]) -> Result<Mailer, MailerError> {
        Mailer::from_settings(|name| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn resend_settings_and_legacy_resend_smtp_settings_use_the_sdk() {
        for values in [
            vec![
                ("RESEND_API_KEY", "re_test"),
                ("RESEND_FROM", "App <a@example.com>"),
                ("RESEND_REPLY_TO", "support@example.com"),
            ],
            vec![
                ("SMTP_HOST", "smtp.resend.com"),
                ("SMTP_PASSWORD", "re_test"),
                ("SMTP_FROM", "App <a@example.com>"),
                ("SMTP_REPLY_TO", "support@example.com"),
            ],
        ] {
            let mailer = settings(&values).unwrap();
            assert!(matches!(mailer.0.transport, Transport::Resend(_)));
            assert_eq!(
                mailer.0.reply_to.as_ref().unwrap().email.to_string(),
                "support@example.com"
            );
            assert!(!format!("{mailer:?}").contains("re_test"));
        }
        assert!(settings(&[("RESEND_API_KEY", "re_test")]).is_err());
        assert!(Mailer::resend(" ", "a@example.com").is_err());
        assert!(Mailer::resend("re_test", "invalid").is_err());
    }

    #[test]
    fn unconfigured_delivery_logs_only_in_debug_builds() {
        if cfg!(debug_assertions) {
            assert!(matches!(settings(&[]).unwrap().0.transport, Transport::Log));
        } else {
            assert!(matches!(settings(&[]), Err(MailerError::NotConfigured)));
        }
    }

    #[test]
    fn resend_settings_take_priority_and_other_smtp_providers_still_work() {
        let mailer = settings(&[
            ("RESEND_API_KEY", "re_new"),
            ("RESEND_FROM", "new@example.com"),
            ("RESEND_REPLY_TO", "new-support@example.com"),
            ("SMTP_HOST", "smtp.resend.com"),
            ("SMTP_PASSWORD", "re_old"),
            ("SMTP_FROM", "old@example.com"),
            ("SMTP_REPLY_TO", "old-support@example.com"),
        ])
        .unwrap();
        let Transport::Resend(client) = &mailer.0.transport else {
            panic!("Resend settings must select the SDK");
        };
        assert_eq!(client.api_key(), "re_new");
        assert_eq!(mailer.0.from.email.to_string(), "new@example.com");
        assert_eq!(
            mailer.0.reply_to.as_ref().unwrap().email.to_string(),
            "new-support@example.com"
        );

        let smtp = settings(&[
            ("SMTP_HOST", "smtp.example.com"),
            ("SMTP_FROM", "a@example.com"),
        ])
        .unwrap();
        assert!(matches!(smtp.0.transport, Transport::Smtp(_)));
    }

    #[tokio::test]
    async fn resend_sends_both_bodies_and_reply_to_and_reports_provider_errors() {
        use axum::{
            Json, Router,
            http::{HeaderMap, StatusCode},
            routing::post,
        };
        use serde_json::{Value, json};

        for status in [StatusCode::OK, StatusCode::UNPROCESSABLE_ENTITY] {
            let received = Arc::new(Mutex::new(None));
            let captured = received.clone();
            let handler = move |headers: HeaderMap, Json(body): Json<Value>| {
                let captured = captured.clone();
                async move {
                    *captured.lock().unwrap() = Some((headers, body));
                    let body = if status.is_success() {
                        json!({"id": "test-email-id"})
                    } else {
                        json!({"statusCode": 422, "name": "validation_error", "message": "sender rejected"})
                    };
                    (status, Json(body))
                }
            };
            let app = Router::new().route("/emails", post(handler));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let client = Resend::with_config(
                ConfigBuilder::new("re_test")
                    .base_url(base_url.parse().unwrap())
                    .build(),
            );
            let mailer = Mailer::with_transport(Transport::Resend(client), "App <a@example.com>")
                .unwrap()
                .with_reply_to("Support <support@example.com>")
                .unwrap();
            let result = mailer.send("member@example.com", email()).await;
            server.abort();
            if status.is_success() {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(MailerError::Delivery(message)) if message.contains("sender rejected"))
                );
            }
            let received = received.lock().unwrap();
            let (headers, body) = received.as_ref().unwrap();
            assert_eq!(headers["authorization"], "Bearer re_test");
            assert_eq!(body["from"], "App <a@example.com>");
            assert_eq!(body["to"], json!(["member@example.com"]));
            assert_eq!(body["subject"], "Hello");
            assert_eq!(body["text"], "Text");
            assert_eq!(body["html"], "<p>HTML</p>");
            assert_eq!(body["reply_to"], json!(["Support <support@example.com>"]));
        }
    }

    fn email() -> OutgoingEmail {
        OutgoingEmail {
            subject: "Hello".to_owned(),
            text: "Text".to_owned(),
            html: "<p>HTML</p>".to_owned(),
        }
    }

    #[tokio::test]
    async fn a_memory_mailer_keeps_what_it_sends() {
        let mailer = Mailer::memory();
        mailer.send("member@example.com", email()).await.unwrap();
        assert_eq!(
            mailer.sent(),
            [SentEmail {
                to: "member@example.com".to_owned(),
                email: email(),
            }]
        );
    }

    #[tokio::test]
    async fn a_malformed_recipient_is_refused() {
        let mailer = Mailer::memory();
        assert!(matches!(
            mailer.send("not an address", email()).await,
            Err(MailerError::Delivery(_))
        ));
        assert!(mailer.sent().is_empty());
    }

    #[test]
    fn a_sender_must_be_an_address() {
        assert!(matches!(Mailer::log("nobody"), Err(MailerError::Config(_))));
        assert!(Mailer::log("Media Mancer <noreply@mail.example.com>").is_ok());
        assert!(matches!(
            Mailer::memory().with_reply_to("nobody"),
            Err(MailerError::Config(_))
        ));
    }

    #[test]
    fn smtp_settings_build_a_transport_without_connecting() {
        let credentials = Credentials::new("resend".to_owned(), "re_test".to_owned());
        let mailer = Mailer::smtp(
            "smtp.resend.com",
            465,
            Some(credentials),
            "App <a@example.com>",
        )
        .unwrap()
        .with_reply_to("Support <support@example.com>")
        .unwrap();
        assert!(format!("{mailer:?}").contains("smtp"));
    }
}
