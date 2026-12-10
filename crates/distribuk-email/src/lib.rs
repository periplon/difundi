//! Outbound email delivery adapters (`EmailPort`) for Distribuk:
//! SMTP (`lettre`), Resend, SendGrid, Mailgun, PQ-encrypted `FileCaptureEmailAdapter`, and `NoopEmailAdapter`.

pub mod file_capture;
pub mod http_providers;
pub mod noop;
pub mod smtp;

pub use file_capture::FileCaptureEmailAdapter;
pub use http_providers::{MailgunEmailAdapter, ResendEmailAdapter, SendGridEmailAdapter};
pub use noop::NoopEmailAdapter;
pub use smtp::{SmtpConfig, SmtpEmailAdapter, SmtpTlsMode};

#[cfg(test)]
mod tests;
