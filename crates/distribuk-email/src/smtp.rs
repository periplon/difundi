use std::fmt;

use async_trait::async_trait;
use distribuk_application::{AppResult, ApplicationError, EmailPort};
use distribuk_domain::EmailMessage;
use lettre::message::{Mailbox, MultiPart, SinglePart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

/// TLS mode for SMTP transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpTlsMode {
    StartTls,
    Smtps,
    Plain,
}

impl SmtpTlsMode {
    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "starttls" => Ok(Self::StartTls),
            "smtps" | "tls" => Ok(Self::Smtps),
            "plain" | "none" => Ok(Self::Plain),
            other => Err(ApplicationError::Email(format!(
                "unsupported SMTP tls_mode '{other}' (expected starttls, smtps, or plain)"
            ))),
        }
    }
}

/// Configuration for `SmtpEmailAdapter`.
#[derive(Clone)]
pub struct SmtpConfig {
    pub from_address: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls_mode: SmtpTlsMode,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("from_address", &self.from_address)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("tls_mode", &self.tls_mode)
            .finish()
    }
}

/// Async SMTP `EmailPort` adapter built on `lettre` (`tokio1-rustls-tls`).
pub struct SmtpEmailAdapter {
    from: Mailbox,
    mailer: AsyncSmtpTransport<Tokio1Executor>,
}

impl SmtpEmailAdapter {
    pub fn new(config: SmtpConfig) -> AppResult<Self> {
        let from: Mailbox = config
            .from_address
            .parse()
            .map_err(|e| ApplicationError::Email(format!("invalid SMTP from_address: {e}")))?;

        let mut builder = match config.tls_mode {
            SmtpTlsMode::StartTls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host).map_err(|e| {
                    ApplicationError::Email(format!("init SMTP starttls relay: {e}"))
                })?
            }
            SmtpTlsMode::Smtps => AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
                .map_err(|e| ApplicationError::Email(format!("init SMTP smtps relay: {e}")))?,
            SmtpTlsMode::Plain => {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
            }
        }
        .port(config.port);

        if let (Some(user), Some(pass)) = (config.username, config.password)
            && !user.is_empty()
        {
            builder = builder.credentials(Credentials::new(user, pass));
        }

        Ok(Self {
            from,
            mailer: builder.build(),
        })
    }
}

#[async_trait]
impl EmailPort for SmtpEmailAdapter {
    async fn send(&self, message: EmailMessage) -> AppResult<()> {
        let to: Mailbox = message
            .to
            .as_str()
            .parse()
            .map_err(|e| ApplicationError::Email(format!("invalid recipient mailbox: {e}")))?;

        let email = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(message.subject)
            .multipart(
                MultiPart::alternative()
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_PLAIN)
                            .body(message.text_body),
                    )
                    .singlepart(
                        SinglePart::builder()
                            .header(ContentType::TEXT_HTML)
                            .body(message.html_body),
                    ),
            )
            .map_err(|e| ApplicationError::Email(format!("build SMTP MIME message: {e}")))?;

        self.mailer
            .send(email)
            .await
            .map_err(|e| ApplicationError::Email(format!("SMTP send failed: {e}")))?;
        Ok(())
    }

    fn provider_name(&self) -> &'static str {
        "smtp"
    }
}
