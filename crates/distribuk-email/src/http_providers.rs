use std::time::Duration;

use async_trait::async_trait;
use distribuk_application::{AppResult, ApplicationError, EmailPort};
use distribuk_domain::EmailMessage;
use reqwest::Client;
use reqwest::multipart::Form;
use serde::Serialize;

/// Resend HTTP API `EmailPort` adapter (`POST {api_base}/emails`).
pub struct ResendEmailAdapter {
    client: Client,
    from_address: String,
    api_key: String,
    api_base: String,
}

impl ResendEmailAdapter {
    pub fn new(from_address: String, api_key: String, api_base: String) -> AppResult<Self> {
        if api_key.trim().is_empty() {
            return Err(ApplicationError::Email("Resend api_key is required".into()));
        }
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ApplicationError::Email(format!("init Resend HTTP client: {e}")))?;
        Ok(Self {
            client,
            from_address,
            api_key,
            api_base: api_base.trim_end_matches('/').to_owned(),
        })
    }
}

#[derive(Serialize)]
struct ResendPayload<'a> {
    from: &'a str,
    to: [&'a str; 1],
    subject: &'a str,
    text: &'a str,
    html: &'a str,
}

#[async_trait]
impl EmailPort for ResendEmailAdapter {
    async fn send(&self, message: EmailMessage) -> AppResult<()> {
        let url = format!("{}/emails", self.api_base);
        let payload = ResendPayload {
            from: &self.from_address,
            to: [message.to.as_str()],
            subject: &message.subject,
            text: &message.text_body,
            html: &message.html_body,
        };

        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|e| ApplicationError::Email(format!("Resend request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ApplicationError::Email(format!(
                "Resend API returned {status}: {body}"
            )));
        }
        Ok(())
    }

    fn provider_name(&self) -> &'static str {
        "resend"
    }
}

/// SendGrid HTTP v3 API `EmailPort` adapter (`POST {api_base}/v3/mail/send`).
pub struct SendGridEmailAdapter {
    client: Client,
    from_email: String,
    from_name: Option<String>,
    api_key: String,
    api_base: String,
}

impl SendGridEmailAdapter {
    pub fn new(from_address: String, api_key: String, api_base: String) -> AppResult<Self> {
        if api_key.trim().is_empty() {
            return Err(ApplicationError::Email(
                "SendGrid api_key is required".into(),
            ));
        }
        let (from_name, from_email) = split_display_from(&from_address);
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ApplicationError::Email(format!("init SendGrid HTTP client: {e}")))?;
        Ok(Self {
            client,
            from_email,
            from_name,
            api_key,
            api_base: api_base.trim_end_matches('/').to_owned(),
        })
    }
}

#[derive(Serialize)]
struct SendGridAddress<'a> {
    email: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

#[derive(Serialize)]
struct SendGridPersonalization<'a> {
    to: [SendGridAddress<'a>; 1],
}

#[derive(Serialize)]
struct SendGridContent<'a> {
    #[serde(rename = "type")]
    mime: &'a str,
    value: &'a str,
}

#[derive(Serialize)]
struct SendGridPayload<'a> {
    personalizations: [SendGridPersonalization<'a>; 1],
    from: SendGridAddress<'a>,
    subject: &'a str,
    content: [SendGridContent<'a>; 2],
}

#[async_trait]
impl EmailPort for SendGridEmailAdapter {
    async fn send(&self, message: EmailMessage) -> AppResult<()> {
        let url = format!("{}/v3/mail/send", self.api_base);
        let payload = SendGridPayload {
            personalizations: [SendGridPersonalization {
                to: [SendGridAddress {
                    email: message.to.as_str(),
                    name: None,
                }],
            }],
            from: SendGridAddress {
                email: &self.from_email,
                name: self.from_name.as_deref(),
            },
            subject: &message.subject,
            content: [
                SendGridContent {
                    mime: "text/plain",
                    value: &message.text_body,
                },
                SendGridContent {
                    mime: "text/html",
                    value: &message.html_body,
                },
            ],
        };

        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|e| ApplicationError::Email(format!("SendGrid request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ApplicationError::Email(format!(
                "SendGrid API returned {status}: {body}"
            )));
        }
        Ok(())
    }

    fn provider_name(&self) -> &'static str {
        "sendgrid"
    }
}

/// Mailgun HTTP v3 API `EmailPort` adapter (`POST {api_base}/v3/{domain}/messages`).
pub struct MailgunEmailAdapter {
    client: Client,
    from_address: String,
    api_key: String,
    domain: String,
    api_base: String,
}

impl MailgunEmailAdapter {
    pub fn new(
        from_address: String,
        api_key: String,
        domain: String,
        api_base: String,
    ) -> AppResult<Self> {
        if api_key.trim().is_empty() || domain.trim().is_empty() {
            return Err(ApplicationError::Email(
                "Mailgun api_key and domain are required".into(),
            ));
        }
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ApplicationError::Email(format!("init Mailgun HTTP client: {e}")))?;
        Ok(Self {
            client,
            from_address,
            api_key,
            domain: domain.trim().to_owned(),
            api_base: api_base.trim_end_matches('/').to_owned(),
        })
    }
}

#[async_trait]
impl EmailPort for MailgunEmailAdapter {
    async fn send(&self, message: EmailMessage) -> AppResult<()> {
        let url = format!("{}/v3/{}/messages", self.api_base, self.domain);
        let form = Form::new()
            .text("from", self.from_address.clone())
            .text("to", message.to.as_str().to_owned())
            .text("subject", message.subject)
            .text("text", message.text_body)
            .text("html", message.html_body);

        let resp = self
            .client
            .post(&url)
            .basic_auth("api", Some(&self.api_key))
            .multipart(form)
            .send()
            .await
            .map_err(|e| ApplicationError::Email(format!("Mailgun request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ApplicationError::Email(format!(
                "Mailgun API returned {status}: {body}"
            )));
        }
        Ok(())
    }

    fn provider_name(&self) -> &'static str {
        "mailgun"
    }
}

/// Parses `"Display Name <user@example.com>"` into `(Some("Display Name"), "user@example.com")`.
fn split_display_from(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if let (Some(lt), Some(gt)) = (trimmed.find('<'), trimmed.rfind('>'))
        && lt < gt
    {
        let name = trimmed[..lt].trim().trim_matches('"');
        let email = trimmed[lt + 1..gt].trim();
        let name_opt = if name.is_empty() {
            None
        } else {
            Some(name.to_owned())
        };
        return (name_opt, email.to_owned());
    }
    (None, trimmed.to_owned())
}
