use chrono::{DateTime, Utc};
use difundi_domain::{Email, EmailCategory, EmailMessage, ExpirationPolicy};

/// Escapes HTML special characters to prevent injection in HTML email bodies.
pub fn escape_html(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn format_expiration_summary(policy: &ExpirationPolicy) -> String {
    let mut parts = Vec::new();
    if let Some(start) = policy.available_from {
        parts.push(format!("Available from: {}", start.to_rfc3339()));
    }
    if let Some(exp) = policy.expires_at {
        parts.push(format!("Expires at: {}", exp.to_rfc3339()));
    }
    if let Some(max) = policy.max_downloads {
        parts.push(format!("Max total downloads: {max}"));
    }
    if let Some(per) = policy.max_downloads_per_recipient {
        parts.push(format!("Max downloads per recipient: {per}"));
    }
    if let Some(inactivity) = policy.inactivity_duration_secs {
        parts.push(format!("Inactivity timeout: {inactivity} seconds"));
    }
    if parts.is_empty() {
        "No automatic expiration configured.".to_owned()
    } else {
        parts.join(" | ")
    }
}

/// Builds a `ShareInvite` notification email. Passphrases are NEVER included.
pub fn build_share_invite_email(
    recipient: Email,
    owner_display_name: &str,
    owner_email: &Email,
    share_title: &str,
    share_url: &str,
    expiration_policy: &ExpirationPolicy,
    requires_passphrase: bool,
) -> EmailMessage {
    let exp_summary = format_expiration_summary(expiration_policy);
    let passphrase_note_text = if requires_passphrase {
        "This share is protected with a passphrase. Obtain the passphrase directly from the sender."
    } else {
        "No passphrase is required."
    };

    let subject = format!("{owner_display_name} shared \"{share_title}\" with you on Difundi");
    let text_body = format!(
        "{owner_display_name} ({owner_email}) shared \"{share_title}\" with you via Difundi.\n\n\
         Access link: {share_url}\n\
         Expiration policy: {exp_summary}\n\
         Security note: {passphrase_note_text}\n"
    );

    let html_body = format!(
        "<!doctype html><html><body style=\"font-family:sans-serif;color:#111;\">\
         <h2>You received a secure Difundi share</h2>\
         <p><strong>{}</strong> ({}) shared <strong>{}</strong> with you.</p>\
         <p><a href=\"{}\" style=\"display:inline-block;padding:10px 16px;background:#111;color:#fff;text-decoration:none;border-radius:6px;\">Open Share</a></p>\
         <p><small>Direct URL: {}</small></p>\
         <p><strong>Expiration:</strong> {}</p>\
         <p><em>{}</em></p>\
         </body></html>",
        escape_html(owner_display_name),
        escape_html(owner_email.as_str()),
        escape_html(share_title),
        escape_html(share_url),
        escape_html(share_url),
        escape_html(&exp_summary),
        escape_html(passphrase_note_text),
    );

    EmailMessage {
        to: recipient,
        subject,
        text_body,
        html_body,
        category: EmailCategory::ShareInvite,
    }
}

/// Builds a `DownloadReceipt` notification email sent to the share owner.
pub fn build_download_receipt_email(
    owner_email: Email,
    resource_name: &str,
    downloader_label: &str,
    downloaded_at: DateTime<Utc>,
    total_downloads: u64,
    max_downloads: Option<u64>,
) -> EmailMessage {
    let quota_str = match max_downloads {
        Some(max) => format!("{total_downloads} / {max} downloads used"),
        None => format!("{total_downloads} total downloads"),
    };
    let ts_str = downloaded_at.to_rfc3339();
    let subject = format!("Difundi download receipt: {resource_name}");
    let text_body = format!(
        "Your shared resource \"{resource_name}\" was downloaded.\n\n\
         Downloader: {downloader_label}\n\
         Timestamp (UTC): {ts_str}\n\
         Usage: {quota_str}\n"
    );
    let html_body = format!(
        "<!doctype html><html><body style=\"font-family:sans-serif;color:#111;\">\
         <h2>Download Receipt</h2>\
         <p>Your shared resource <strong>{}</strong> was downloaded.</p>\
         <ul>\
           <li><strong>Downloader:</strong> {}</li>\
           <li><strong>Timestamp (UTC):</strong> {}</li>\
           <li><strong>Usage:</strong> {}</li>\
         </ul>\
         </body></html>",
        escape_html(resource_name),
        escape_html(downloader_label),
        escape_html(&ts_str),
        escape_html(&quota_str),
    );

    EmailMessage {
        to: owner_email,
        subject,
        text_body,
        html_body,
        category: EmailCategory::DownloadReceipt,
    }
}

/// Builds a `ShareExpiredAlert` notification email sent once when a share expires or is exhausted.
pub fn build_share_expired_email(
    owner_email: Email,
    share_title: &str,
    reason: &str,
    expired_at: DateTime<Utc>,
) -> EmailMessage {
    let ts_str = expired_at.to_rfc3339();
    let subject = format!("Difundi share expired: {share_title}");
    let text_body = format!(
        "Your Difundi share \"{share_title}\" is no longer active.\n\n\
         Reason: {reason}\n\
         Detected at (UTC): {ts_str}\n"
    );
    let html_body = format!(
        "<!doctype html><html><body style=\"font-family:sans-serif;color:#111;\">\
         <h2>Share Expired</h2>\
         <p>Your Difundi share <strong>{}</strong> is no longer active.</p>\
         <ul>\
           <li><strong>Reason:</strong> {}</li>\
           <li><strong>Detected at (UTC):</strong> {}</li>\
         </ul>\
         </body></html>",
        escape_html(share_title),
        escape_html(reason),
        escape_html(&ts_str),
    );

    EmailMessage {
        to: owner_email,
        subject,
        text_body,
        html_body,
        category: EmailCategory::ShareExpiredAlert,
    }
}

/// Builds an `UnauthorizedAccessAlert` email sent to the share owner on denied access or bad passphrase.
pub fn build_unauthorized_access_email(
    owner_email: Email,
    share_title: &str,
    reason: &str,
    actor_label: &str,
    occurred_at: DateTime<Utc>,
) -> EmailMessage {
    let ts_str = occurred_at.to_rfc3339();
    let subject = format!("Security alert: Unauthorized access attempt on \"{share_title}\"");
    let text_body = format!(
        "An unauthorized access attempt was blocked on your Difundi share \"{share_title}\".\n\n\
         Reason: {reason}\n\
         Actor: {actor_label}\n\
         Timestamp (UTC): {ts_str}\n"
    );
    let html_body = format!(
        "<!doctype html><html><body style=\"font-family:sans-serif;color:#111;\">\
         <h2>Unauthorized Access Attempt Blocked</h2>\
         <p>An unauthorized access attempt was blocked on your Difundi share <strong>{}</strong>.</p>\
         <ul>\
           <li><strong>Reason:</strong> {}</li>\
           <li><strong>Actor:</strong> {}</li>\
           <li><strong>Timestamp (UTC):</strong> {}</li>\
         </ul>\
         </body></html>",
        escape_html(share_title),
        escape_html(reason),
        escape_html(actor_label),
        escape_html(&ts_str),
    );

    EmailMessage {
        to: owner_email,
        subject,
        text_body,
        html_body,
        category: EmailCategory::UnauthorizedAccessAlert,
    }
}
