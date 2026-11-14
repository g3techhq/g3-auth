//! Delivering a message: SMTP in production, the log in development, memory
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
    /// `SMTP_HOST` is not set in a release build. A debug build logs messages
    /// instead.
    NotConfigured,
    /// An environment variable or address is malformed. The message names it.
    Config(String),
    /// The SMTP server refused the message or could not be reached.
    Delivery(String),
}

impl fmt::Display for MailerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured => f.write_str("email delivery is not configured (set SMTP_HOST)"),
            Self::Config(message) => write!(f, "email configuration: {message}"),
            Self::Delivery(message) => write!(f, "email delivery failed: {message}"),
        }
    }
}

impl std::error::Error for MailerError {}

#[derive(Clone)]
enum Transport {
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

/// Where a debug build without SMTP says its messages come from.
const DEVELOPMENT_FROM: &str = "Development <dev@localhost>";

impl Mailer {
    /// Reads the SMTP settings from the environment:
    ///
    /// | Variable | |
    /// | --- | --- |
    /// | `SMTP_HOST` | For Resend, `smtp.resend.com` |
    /// | `SMTP_PORT` | `587` (STARTTLS, the default) or `465` (TLS from the start) |
    /// | `SMTP_USERNAME` | For Resend, `resend` |
    /// | `SMTP_PASSWORD` | For Resend, an API key with sending access only |
    /// | `SMTP_FROM` | `App Name <noreply@mail.example.com>`, on a domain the provider has verified |
    /// | `SMTP_REPLY_TO` | Optional: where a reply goes, such as a support inbox |
    ///
    /// Without `SMTP_HOST`, a debug build logs each message (links included)
    /// instead of sending it, so sign-up works locally; a release build
    /// refuses with [`MailerError::NotConfigured`] rather than pretend.
    ///
    /// # Errors
    ///
    /// When SMTP is not configured in a release build, or a setting is
    /// malformed.
    pub fn from_env() -> Result<Self, MailerError> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
        };

        let Some(host) = var("SMTP_HOST") else {
            if cfg!(debug_assertions) {
                let from = var("SMTP_FROM").unwrap_or_else(|| DEVELOPMENT_FROM.to_owned());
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
            reply_to: Some(parse_mailbox("SMTP_REPLY_TO", reply_to)?),
        })))
    }

    fn with_transport(transport: Transport, from: &str) -> Result<Self, MailerError> {
        Ok(Self(Arc::new(Inner {
            transport,
            from: parse_mailbox("SMTP_FROM", from)?,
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
    /// When `to` is not an address, or the SMTP server refuses or cannot be
    /// reached (within 15 seconds).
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
                    "email not sent (SMTP_HOST is unset in this debug build):\n{}",
                    email.text
                );
                Ok(())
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
