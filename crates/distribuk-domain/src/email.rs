use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::value_objects::Email;

/// Semantic category of an outbound notification email.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailCategory {
    ShareInvite,
    ShareOtpCode,
    DownloadReceipt,
    ShareExpiredAlert,
    UnauthorizedAccessAlert,
    PersonalDataExportedNotice,
    AccountErasedNotice,
    AbuseReportReceipt,
}

/// Outbound email message dispatched through `EmailPort`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailMessage {
    pub to: Email,
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
    pub category: EmailCategory,
}

/// Persisted (PQ-encrypted) captured email record used by `file_capture` email adapter in dev/E2E.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedEmailRecord {
    pub id: Uuid,
    pub captured_at: DateTime<Utc>,
    pub from: String,
    pub to: Email,
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
    pub category: EmailCategory,
}
