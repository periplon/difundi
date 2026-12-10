use async_trait::async_trait;
use difundi_application::{AppResult, EmailPort};
use difundi_domain::EmailMessage;

/// No-op `EmailPort` adapter that logs outbound notification metadata at DEBUG level.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEmailAdapter;

#[async_trait]
impl EmailPort for NoopEmailAdapter {
    async fn send(&self, message: EmailMessage) -> AppResult<()> {
        tracing::debug!(
            to = %message.to,
            category = ?message.category,
            subject = %message.subject,
            "NoopEmailAdapter suppressed outbound email"
        );
        Ok(())
    }

    fn provider_name(&self) -> &'static str {
        "noop"
    }
}
