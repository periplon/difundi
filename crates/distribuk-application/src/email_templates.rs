use chrono::{DateTime, Utc};
use distribuk_domain::{
    AbuseReportCategory, AbuseReportId, Email, EmailCategory, EmailMessage, ExpirationPolicy,
    Locale,
};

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

/// Wraps technical LTR values (URLs, emails, UUIDs, timestamps, SHA-256) in a bidi-isolated
/// LTR span so Arabic RTL rendering never scrambles technical identifiers.
fn bidi_tech(locale: Locale, value: &str) -> String {
    let escaped = escape_html(value);
    if locale.is_rtl() {
        format!("<span dir=\"ltr\" style=\"unicode-bidi:isolate;\">{escaped}</span>")
    } else {
        escaped
    }
}

fn wrap_html(locale: Locale, inner_html: &str) -> String {
    let lang = locale.as_str();
    let dir = locale.dir().as_str();
    format!(
        "<!doctype html><html lang=\"{lang}\" dir=\"{dir}\"><body dir=\"{dir}\" \
         style=\"font-family:system-ui,-apple-system,sans-serif;color:#0F172A;line-height:1.6;\">\
         {inner_html}</body></html>"
    )
}

fn format_expiration_summary(locale: Locale, policy: &ExpirationPolicy) -> String {
    let mut parts = Vec::new();
    if let Some(start) = policy.available_from {
        let lbl = match locale {
            Locale::En => "Available from",
            Locale::Es => "Disponible desde",
            Locale::Fr => "Disponible à partir du",
            Locale::De => "Verfügbar ab",
            Locale::Ja => "公開開始日時",
            Locale::Ar => "متاح اعتباراً من",
        };
        parts.push(format!("{lbl}: {}", start.to_rfc3339()));
    }
    if let Some(exp) = policy.expires_at {
        let lbl = match locale {
            Locale::En => "Expires at",
            Locale::Es => "Caduca el",
            Locale::Fr => "Expire le",
            Locale::De => "Läuft ab am",
            Locale::Ja => "有効期限",
            Locale::Ar => "ينتهي في",
        };
        parts.push(format!("{lbl}: {}", exp.to_rfc3339()));
    }
    if let Some(max) = policy.max_downloads {
        let lbl = match locale {
            Locale::En => "Max total downloads",
            Locale::Es => "Descargas máximas totales",
            Locale::Fr => "Téléchargements max au total",
            Locale::De => "Max. Downloads gesamt",
            Locale::Ja => "最大総ダウンロード数",
            Locale::Ar => "الحد الأقصى للتنزيلات",
        };
        parts.push(format!("{lbl}: {max}"));
    }
    if let Some(per) = policy.max_downloads_per_recipient {
        let lbl = match locale {
            Locale::En => "Max per recipient",
            Locale::Es => "Máximo por destinatario",
            Locale::Fr => "Max par destinataire",
            Locale::De => "Max. pro Empfänger",
            Locale::Ja => "受信者あたりの上限",
            Locale::Ar => "الحد الأقصى لكل مستلم",
        };
        parts.push(format!("{lbl}: {per}"));
    }
    if let Some(inactivity) = policy.inactivity_duration_secs {
        let lbl = match locale {
            Locale::En => "Inactivity timeout (s)",
            Locale::Es => "Caducidad por inactividad (s)",
            Locale::Fr => "Expiration d'inactivité (s)",
            Locale::De => "Inaktivitäts-Timeout (s)",
            Locale::Ja => "無操作タイムアウト（秒）",
            Locale::Ar => "مهلة عدم النشاط (ثانية)",
        };
        parts.push(format!("{lbl}: {inactivity}"));
    }
    if parts.is_empty() {
        match locale {
            Locale::En => "No automatic expiration configured.".to_owned(),
            Locale::Es => "Sin caducidad automática configurada.".to_owned(),
            Locale::Fr => "Aucune expiration automatique configurée.".to_owned(),
            Locale::De => "Kein automatischer Ablauf konfiguriert.".to_owned(),
            Locale::Ja => "自動有効期限は設定されていません。".to_owned(),
            Locale::Ar => "لم يتم تكوين انتهاء صلاحية تلقائي.".to_owned(),
        }
    } else {
        parts.join(" | ")
    }
}

/// 1. Builds a localized `ShareInvite` notification email. Passphrases are NEVER included.
#[allow(clippy::too_many_arguments)]
pub fn build_share_invite_email(
    locale: Locale,
    recipient: Email,
    owner_display_name: &str,
    owner_email: &Email,
    share_title: &str,
    share_url: &str,
    expiration_policy: &ExpirationPolicy,
    requires_passphrase: bool,
) -> EmailMessage {
    let exp_summary = format_expiration_summary(locale, expiration_policy);
    let (subject, heading, intro, btn_label, url_lbl, exp_lbl, pass_note) = match locale {
        Locale::En => (
            format!("{owner_display_name} shared \"{share_title}\" with you on Distribuk"),
            "You received a secure Distribuk share",
            format!("{owner_display_name} ({owner_email}) shared \"{share_title}\" with you via Distribuk."),
            "Open Share",
            "Direct URL",
            "Expiration policy",
            if requires_passphrase {
                "This share is protected with a passphrase. Obtain the passphrase directly from the sender."
            } else {
                "No passphrase is required."
            },
        ),
        Locale::Es => (
            format!("{owner_display_name} compartió \"{share_title}\" contigo en Distribuk"),
            "Has recibido un enlace seguro de Distribuk",
            format!("{owner_display_name} ({owner_email}) compartió \"{share_title}\" contigo a través de Distribuk."),
            "Abrir enlace",
            "URL directa",
            "Política de caducidad",
            if requires_passphrase {
                "Este enlace está protegido con frase de acceso. Solicítala directamente al remitente."
            } else {
                "No se requiere frase de acceso."
            },
        ),
        Locale::Fr => (
            format!("{owner_display_name} a partagé « {share_title} » avec vous sur Distribuk"),
            "Vous avez reçu un partage sécurisé Distribuk",
            format!("{owner_display_name} ({owner_email}) a partagé « {share_title} » avec vous via Distribuk."),
            "Ouvrir le partage",
            "Lien direct",
            "Politique d'expiration",
            if requires_passphrase {
                "Ce partage est protégé par une phrase secrète. Demandez-la directement à l'expéditeur."
            } else {
                "Aucune phrase secrète n'est requise."
            },
        ),
        Locale::De => (
            format!("{owner_display_name} hat „{share_title}“ mit Ihnen über Distribuk geteilt"),
            "Sie haben eine sichere Distribuk-Freigabe erhalten",
            format!("{owner_display_name} ({owner_email}) hat „{share_title}“ über Distribuk mit Ihnen geteilt."),
            "Freigabe öffnen",
            "Direktlink",
            "Ablaufrichtlinie",
            if requires_passphrase {
                "Diese Freigabe ist durch eine Passphrase geschützt. Bitte erfragen Sie diese direkt beim Absender."
            } else {
                "Keine Passphrase erforderlich."
            },
        ),
        Locale::Ja => (
            format!("{owner_display_name} が Distribuk で「{share_title}」を共有しました"),
            "安全な Distribuk 共有が届きました",
            format!("{owner_display_name} ({owner_email}) が Distribuk 経由で「{share_title}」を共有しました。"),
            "共有を開く",
            "直接リンク",
            "有効期限ポリシー",
            if requires_passphrase {
                "この共有はパスフレーズで保護されています。送信者から直接パスフレーズを受け取ってください。"
            } else {
                "パスフレーズは不要です。"
            },
        ),
        Locale::Ar => (
            format!("{owner_display_name} شارك \"{share_title}\" معك عبر Distribuk"),
            "لقد تلقيت مشاركة آمنة عبر Distribuk",
            format!("قام {owner_display_name} ({owner_email}) بمشاركة \"{share_title}\" معك عبر Distribuk."),
            "فتح المشاركة",
            "الرابط المباشر",
            "سياسة انتهاء الصلاحية",
            if requires_passphrase {
                "هذه المشاركة محمية بعبارة مرور. يرجى الحصول عليها مباشرة من المرسل."
            } else {
                "لا يلزم إدخال عبارة مرور."
            },
        ),
    };

    let text_body = format!(
        "{intro}\n\n{url_lbl}: {share_url}\n{exp_lbl}: {exp_summary}\n{pass_note}\n"
    );
    let inner = format!(
        "<h2>{}</h2>\
         <p><strong>{}</strong> ({}) — <strong>{}</strong></p>\
         <p><a href=\"{}\" style=\"display:inline-block;padding:10px 16px;background:#0F172A;color:#fff;text-decoration:none;border-radius:6px;\">{}</a></p>\
         <p><small>{}: {}</small></p>\
         <p><strong>{}:</strong> {}</p>\
         <p><em>{}</em></p>",
        escape_html(heading),
        escape_html(owner_display_name),
        bidi_tech(locale, owner_email.as_str()),
        escape_html(share_title),
        escape_html(share_url),
        escape_html(btn_label),
        escape_html(url_lbl),
        bidi_tech(locale, share_url),
        escape_html(exp_lbl),
        escape_html(&exp_summary),
        escape_html(pass_note),
    );

    EmailMessage {
        to: recipient,
        subject,
        text_body,
        html_body: wrap_html(locale, &inner),
        category: EmailCategory::ShareInvite,
    }
}

/// 2. Builds a localized `DownloadReceipt` notification email sent to the share owner.
pub fn build_download_receipt_email(
    locale: Locale,
    owner_email: Email,
    resource_name: &str,
    downloader_label: &str,
    downloaded_at: DateTime<Utc>,
    total_downloads: u64,
    max_downloads: Option<u64>,
) -> EmailMessage {
    let ts_str = downloaded_at.to_rfc3339();
    let quota_str = match max_downloads {
        Some(max) => format!("{total_downloads} / {max}"),
        None => format!("{total_downloads}"),
    };
    let (subject, heading, intro, dl_lbl, ts_lbl, usage_lbl) = match locale {
        Locale::En => (
            format!("Distribuk download receipt: {resource_name}"),
            "Download Receipt",
            format!("Your shared resource \"{resource_name}\" was downloaded."),
            "Downloader",
            "Timestamp (UTC)",
            "Downloads used",
        ),
        Locale::Es => (
            format!("Recibo de descarga de Distribuk: {resource_name}"),
            "Recibo de descarga",
            format!("Tu recurso compartido \"{resource_name}\" ha sido descargado."),
            "Destinatario",
            "Fecha y hora (UTC)",
            "Descargas realizadas",
        ),
        Locale::Fr => (
            format!("Accusé de téléchargement Distribuk : {resource_name}"),
            "Accusé de téléchargement",
            format!("Votre ressource partagée « {resource_name} » a été téléchargée."),
            "Destinataire",
            "Horodatage (UTC)",
            "Téléchargements utilisés",
        ),
        Locale::De => (
            format!("Distribuk-Download-Bestätigung: {resource_name}"),
            "Download-Bestätigung",
            format!("Ihre geteilte Ressource „{resource_name}“ wurde heruntergeladen."),
            "Heruntergeladen von",
            "Zeitstempel (UTC)",
            "Genutzte Downloads",
        ),
        Locale::Ja => (
            format!("Distribuk ダウンロード通知: {resource_name}"),
            "ダウンロード通知",
            format!("共有リソース「{resource_name}」がダウンロードされました。"),
            "ダウンロード実行者",
            "日時 (UTC)",
            "ダウンロード回数",
        ),
        Locale::Ar => (
            format!("إشعار تنزيل من Distribuk: {resource_name}"),
            "إيصال التنزيل",
            format!("تم تنزيل المورد المشترك \"{resource_name}\"."),
            "المستلم",
            "الوقت (UTC)",
            "التنزيلات المستخدمة",
        ),
    };

    let text_body = format!(
        "{intro}\n\n{dl_lbl}: {downloader_label}\n{ts_lbl}: {ts_str}\n{usage_lbl}: {quota_str}\n"
    );
    let inner = format!(
        "<h2>{}</h2><p>{}</p><ul>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li></ul>",
        escape_html(heading),
        escape_html(&intro),
        escape_html(dl_lbl),
        bidi_tech(locale, downloader_label),
        escape_html(ts_lbl),
        bidi_tech(locale, &ts_str),
        escape_html(usage_lbl),
        bidi_tech(locale, &quota_str),
    );

    EmailMessage {
        to: owner_email,
        subject,
        text_body,
        html_body: wrap_html(locale, &inner),
        category: EmailCategory::DownloadReceipt,
    }
}

/// 3. Builds a localized `ShareExpiredAlert` notification email sent once when a share expires/exhausts.
pub fn build_share_expired_email(
    locale: Locale,
    owner_email: Email,
    share_title: &str,
    reason: &str,
    expired_at: DateTime<Utc>,
) -> EmailMessage {
    let ts_str = expired_at.to_rfc3339();
    let (subject, heading, intro, reason_lbl, ts_lbl) = match locale {
        Locale::En => (
            format!("Distribuk share expired: {share_title}"),
            "Share Expired",
            format!("Your Distribuk share \"{share_title}\" is no longer active."),
            "Reason",
            "Detected at (UTC)",
        ),
        Locale::Es => (
            format!("Enlace de Distribuk caducado: {share_title}"),
            "Enlace caducado",
            format!("Tu enlace compartido de Distribuk \"{share_title}\" ya no está activo."),
            "Motivo",
            "Detectado el (UTC)",
        ),
        Locale::Fr => (
            format!("Partage Distribuk expiré : {share_title}"),
            "Partage expiré",
            format!("Votre partage Distribuk « {share_title} » n'est plus actif."),
            "Raison",
            "Détecté le (UTC)",
        ),
        Locale::De => (
            format!("Distribuk-Freigabe abgelaufen: {share_title}"),
            "Freigabe abgelaufen",
            format!("Ihre Distribuk-Freigabe „{share_title}“ ist nicht mehr aktiv."),
            "Grund",
            "Erkannt am (UTC)",
        ),
        Locale::Ja => (
            format!("Distribuk 共有リンクの有効期限切れ: {share_title}"),
            "共有リンクの有効期限切れ",
            format!("Distribuk の共有「{share_title}」は有効ではなくなりました。"),
            "理由",
            "検出日時 (UTC)",
        ),
        Locale::Ar => (
            format!("انتهت صلاحية مشاركة Distribuk: {share_title}"),
            "انتهاء صلاحية المشاركة",
            format!("لم تعد مشاركة Distribuk \"{share_title}\" نشطة."),
            "السبب",
            "وقت الاكتشاف (UTC)",
        ),
    };

    let text_body = format!("{intro}\n\n{reason_lbl}: {reason}\n{ts_lbl}: {ts_str}\n");
    let inner = format!(
        "<h2>{}</h2><p>{}</p><ul>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li></ul>",
        escape_html(heading),
        escape_html(&intro),
        escape_html(reason_lbl),
        escape_html(reason),
        escape_html(ts_lbl),
        bidi_tech(locale, &ts_str),
    );

    EmailMessage {
        to: owner_email,
        subject,
        text_body,
        html_body: wrap_html(locale, &inner),
        category: EmailCategory::ShareExpiredAlert,
    }
}

/// 4. Builds a localized `UnauthorizedAccessAlert` email sent to the share owner.
pub fn build_unauthorized_access_email(
    locale: Locale,
    owner_email: Email,
    share_title: &str,
    reason: &str,
    actor_label: &str,
    occurred_at: DateTime<Utc>,
) -> EmailMessage {
    let ts_str = occurred_at.to_rfc3339();
    let (subject, heading, intro, reason_lbl, actor_lbl, ts_lbl) = match locale {
        Locale::En => (
            format!("Security alert: Unauthorized access attempt on \"{share_title}\""),
            "Unauthorized Access Attempt Blocked",
            format!("An unauthorized access attempt was blocked on your Distribuk share \"{share_title}\"."),
            "Reason",
            "Actor",
            "Timestamp (UTC)",
        ),
        Locale::Es => (
            format!("Alerta de seguridad: Intento de acceso no autorizado en \"{share_title}\""),
            "Intento de acceso no autorizado bloqueado",
            format!("Se bloqueó un intento de acceso no autorizado en tu enlace \"{share_title}\"."),
            "Motivo",
            "Actor",
            "Fecha y hora (UTC)",
        ),
        Locale::Fr => (
            format!("Alerte de sécurité : Tentative d'accès non autorisé sur « {share_title} »"),
            "Tentative d'accès non autorisé bloquée",
            format!("Une tentative d'accès non autorisé a été bloquée sur votre partage « {share_title} »."),
            "Raison",
            "Acteur",
            "Horodatage (UTC)",
        ),
        Locale::De => (
            format!("Sicherheitswarnung: Unbefugter Zugriffsversuch auf „{share_title}“"),
            "Unbefugter Zugriffsversuch blockiert",
            format!("Ein unbefugter Zugriffsversuch auf Ihre Freigabe „{share_title}“ wurde blockiert."),
            "Grund",
            "Akteur",
            "Zeitstempel (UTC)",
        ),
        Locale::Ja => (
            format!("セキュリティ警告: 不正アクセス試行「{share_title}」"),
            "不正アクセス試行をブロックしました",
            format!("共有「{share_title}」に対する不正なアクセス試行がブロックされました。"),
            "理由",
            "アクター",
            "日時 (UTC)",
        ),
        Locale::Ar => (
            format!("تنبيه أمني: محاولة وصول غير مصرح بها إلى \"{share_title}\""),
            "تم حظر محاولة وصول غير مصرح بها",
            format!("تم حظر محاولة وصول غير مصرح بها إلى مشاركة Distribuk \"{share_title}\"."),
            "السبب",
            "الجهة",
            "الوقت (UTC)",
        ),
    };

    let text_body = format!(
        "{intro}\n\n{reason_lbl}: {reason}\n{actor_lbl}: {actor_label}\n{ts_lbl}: {ts_str}\n"
    );
    let inner = format!(
        "<h2>{}</h2><p>{}</p><ul>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li></ul>",
        escape_html(heading),
        escape_html(&intro),
        escape_html(reason_lbl),
        escape_html(reason),
        escape_html(actor_lbl),
        bidi_tech(locale, actor_label),
        escape_html(ts_lbl),
        bidi_tech(locale, &ts_str),
    );

    EmailMessage {
        to: owner_email,
        subject,
        text_body,
        html_body: wrap_html(locale, &inner),
        category: EmailCategory::UnauthorizedAccessAlert,
    }
}

/// 5. Builds a localized `PersonalDataExportedNotice` email (GDPR Art. 15/20 confirmation).
pub fn build_personal_data_exported_email(
    locale: Locale,
    user_email: Email,
    display_name: &str,
    exported_at: DateTime<Utc>,
    request_ip_hash: &str,
    export_sha256: &str,
) -> EmailMessage {
    let ts_str = exported_at.to_rfc3339();
    let (subject, heading, intro, ts_lbl, sha_lbl, ip_lbl) = match locale {
        Locale::En => (
            "Your Distribuk personal data export is ready".to_owned(),
            "Personal Data Export Confirmed",
            format!("Hello {display_name}, a cryptographically signed copy of your personal data was exported."),
            "Exported at (UTC)",
            "Archive SHA-256",
            "Request IP Fingerprint",
        ),
        Locale::Es => (
            "Confirmación de exportación de tus datos personales en Distribuk".to_owned(),
            "Exportación de datos personales confirmada",
            format!("Hola {display_name}, se ha exportado una copia firmada criptográficamente de tus datos personales."),
            "Exportado el (UTC)",
            "SHA-256 del archivo",
            "Huella IP de la solicitud",
        ),
        Locale::Fr => (
            "Confirmation d'export de vos données personnelles Distribuk".to_owned(),
            "Export de données personnelles confirmé",
            format!("Bonjour {display_name}, une copie signée cryptographiquement de vos données personnelles a été exportée."),
            "Exporté le (UTC)",
            "Empreinte SHA-256",
            "Empreinte IP de la demande",
        ),
        Locale::De => (
            "Bestätigung Ihres Distribuk-Datenexports".to_owned(),
            "Datenexport bestätigt",
            format!("Hallo {display_name}, eine kryptografisch signierte Kopie Ihrer personenbezogenen Daten wurde exportiert."),
            "Exportiert am (UTC)",
            "Archiv-SHA-256",
            "IP-Fingerabdruck der Anfrage",
        ),
        Locale::Ja => (
            "Distribuk 個人データエクスポート完了のお知らせ".to_owned(),
            "個人データエクスポート完了",
            format!("{display_name} 様、暗号署名された個人データアーカイブのエクスポートが完了しました。"),
            "エクスポート日時 (UTC)",
            "アーカイブ SHA-256",
            "リクエスト IP ハッシュ",
        ),
        Locale::Ar => (
            "تأكيد تصدير بياناتك الشخصية في Distribuk".to_owned(),
            "تأكيد تصدير البيانات الشخصية",
            format!("مرحباً {display_name}، تم تصدير نسخة موقعة تشفيرياً من بياناتك الشخصية."),
            "تاريخ التصدير (UTC)",
            "بصمة SHA-256 للأرشيف",
            "بصمة عنوان IP للطلب",
        ),
    };

    let text_body = format!(
        "{intro}\n\n{ts_lbl}: {ts_str}\n{sha_lbl}: {export_sha256}\n{ip_lbl}: {request_ip_hash}\n"
    );
    let inner = format!(
        "<h2>{}</h2><p>{}</p><ul>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li></ul>",
        escape_html(heading),
        escape_html(&intro),
        escape_html(ts_lbl),
        bidi_tech(locale, &ts_str),
        escape_html(sha_lbl),
        bidi_tech(locale, export_sha256),
        escape_html(ip_lbl),
        bidi_tech(locale, request_ip_hash),
    );

    EmailMessage {
        to: user_email,
        subject,
        text_body,
        html_body: wrap_html(locale, &inner),
        category: EmailCategory::PersonalDataExportedNotice,
    }
}

/// 6. Builds a localized `AccountErasedNotice` email (GDPR Art. 17 final erasure receipt).
#[allow(clippy::too_many_arguments)]
pub fn build_account_erased_email(
    locale: Locale,
    user_email: Email,
    display_name: &str,
    erased_at: DateTime<Utc>,
    erased_assets: u64,
    erased_groups: u64,
    erased_shares: u64,
) -> EmailMessage {
    let ts_str = erased_at.to_rfc3339();
    let (subject, heading, intro, ts_lbl, summary_lbl) = match locale {
        Locale::En => (
            "Your Distribuk account and personal data have been erased".to_owned(),
            "Account Erasure Complete",
            format!("Hello {display_name}, your Distribuk account, files, groups, shares, and sessions have been permanently erased."),
            "Erased at (UTC)",
            format!("Assets: {erased_assets} | Groups: {erased_groups} | Shares: {erased_shares}"),
        ),
        Locale::Es => (
            "Tu cuenta y datos personales de Distribuk han sido eliminados".to_owned(),
            "Eliminación de cuenta completada",
            format!("Hola {display_name}, tu cuenta, archivos, grupos, enlaces y sesiones de Distribuk han sido eliminados permanentemente."),
            "Eliminado el (UTC)",
            format!("Archivos: {erased_assets} | Grupos: {erased_groups} | Enlaces: {erased_shares}"),
        ),
        Locale::Fr => (
            "Votre compte et vos données personnelles Distribuk ont été effacés".to_owned(),
            "Effacement du compte terminé",
            format!("Bonjour {display_name}, votre compte Distribuk, vos fichiers, groupes, partages et sessions ont été définitivement supprimés."),
            "Effacé le (UTC)",
            format!("Fichiers : {erased_assets} | Groupes : {erased_groups} | Partages : {erased_shares}"),
        ),
        Locale::De => (
            "Ihr Distribuk-Konto und Ihre personenbezogenen Daten wurden gelöscht".to_owned(),
            "Kontolöschung abgeschlossen",
            format!("Hallo {display_name}, Ihr Distribuk-Konto sowie alle Dateien, Gruppen, Freigaben und Sitzungen wurden dauerhaft gelöscht."),
            "Gelöscht am (UTC)",
            format!("Dateien: {erased_assets} | Gruppen: {erased_groups} | Freigaben: {erased_shares}"),
        ),
        Locale::Ja => (
            "Distribuk アカウントおよび個人データの削除完了".to_owned(),
            "アカウント削除完了",
            format!("{display_name} 様、Distribuk アカウントおよびすべてのファイル・グループ・共有・セッションが完全に削除されました。"),
            "削除日時 (UTC)",
            format!("アセット: {erased_assets} | グループ: {erased_groups} | 共有: {erased_shares}"),
        ),
        Locale::Ar => (
            "تم محو حسابك وبياناتك الشخصية في Distribuk".to_owned(),
            "اكتمل محو الحساب",
            format!("مرحباً {display_name}، تم محو حسابك في Distribuk وجميع الملفات والمجموعات والمشاركات والجلسات بشكل دائم."),
            "تاريخ المحو (UTC)",
            format!("الملفات: {erased_assets} | المجموعات: {erased_groups} | المشاركات: {erased_shares}"),
        ),
    };

    let text_body = format!("{intro}\n\n{ts_lbl}: {ts_str}\n{summary_lbl}\n");
    let inner = format!(
        "<h2>{}</h2><p>{}</p><ul>\
         <li><strong>{}:</strong> {}</li>\
         <li>{}</li></ul>",
        escape_html(heading),
        escape_html(&intro),
        escape_html(ts_lbl),
        bidi_tech(locale, &ts_str),
        escape_html(&summary_lbl),
    );

    EmailMessage {
        to: user_email,
        subject,
        text_body,
        html_body: wrap_html(locale, &inner),
        category: EmailCategory::AccountErasedNotice,
    }
}

/// 7. Builds a localized `AbuseReportReceipt` email (EU DSA Art. 16(4) confirmation of receipt).
pub fn build_abuse_report_receipt_email(
    locale: Locale,
    reporter_email: Email,
    report_id: AbuseReportId,
    category: AbuseReportCategory,
    received_at: DateTime<Utc>,
) -> EmailMessage {
    let id_str = report_id.to_string();
    let ts_str = received_at.to_rfc3339();
    let cat_str = category.as_str();
    let (subject, heading, intro, ref_lbl, cat_lbl, ts_lbl) = match locale {
        Locale::En => (
            format!("Distribuk notice received (Ref: {id_str})"),
            "Notice & Action Report Received",
            "Thank you. Your compliance/abuse notice has been recorded for review in accordance with EU DSA Art. 16.",
            "Reference ID",
            "Category",
            "Received at (UTC)",
        ),
        Locale::Es => (
            format!("Aviso recibido en Distribuk (Ref.: {id_str})"),
            "Aviso de cumplimiento recibido",
            "Gracias. Tu aviso ha sido registrado para su revisión conforme al Art. 16 de la DSA de la UE.",
            "ID de referencia",
            "Categoría",
            "Recibido el (UTC)",
        ),
        Locale::Fr => (
            format!("Signalement reçu par Distribuk (Réf. : {id_str})"),
            "Signalement bien reçu",
            "Merci. Votre signalement a été enregistré pour examen conformément à l'art. 16 du DSA de l'UE.",
            "Référence",
            "Catégorie",
            "Reçu le (UTC)",
        ),
        Locale::De => (
            format!("Distribuk-Meldung eingegangen (Ref.: {id_str})"),
            "Meldung eingegangen",
            "Vielen Dank. Ihre Meldung wurde gemäß Art. 16 EU-DSA zur Prüfung erfasst.",
            "Referenz-ID",
            "Kategorie",
            "Eingegangen am (UTC)",
        ),
        Locale::Ja => (
            format!("Distribuk 通報受付確認（受付番号: {id_str}）"),
            "通報を受け付けました",
            "ご報告ありがとうございます。EU DSA 第16条に基づき確認のため記録しました。",
            "受付番号",
            "カテゴリー",
            "受付日時 (UTC)",
        ),
        Locale::Ar => (
            format!("تم استلام بلاغك في Distribuk (المرجع: {id_str})"),
            "تم استلام البلاغ",
            "شكراً لك. تم تسجيل بلاغك للمراجعة وفقاً للمادة 16 من قانون الخدمات الرقمية الأوروبي (DSA).",
            "رقم المرجع",
            "الفئة",
            "تاريخ الاستلام (UTC)",
        ),
    };

    let text_body =
        format!("{intro}\n\n{ref_lbl}: {id_str}\n{cat_lbl}: {cat_str}\n{ts_lbl}: {ts_str}\n");
    let inner = format!(
        "<h2>{}</h2><p>{}</p><ul>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li>\
         <li><strong>{}:</strong> {}</li></ul>",
        escape_html(heading),
        escape_html(intro),
        escape_html(ref_lbl),
        bidi_tech(locale, &id_str),
        escape_html(cat_lbl),
        escape_html(cat_str),
        escape_html(ts_lbl),
        bidi_tech(locale, &ts_str),
    );

    EmailMessage {
        to: reporter_email,
        subject,
        text_body,
        html_body: wrap_html(locale, &inner),
        category: EmailCategory::AbuseReportReceipt,
    }
}

/// 8. Builds a localized `ShareOtpCode` verification email with a BiDi-isolated 6-digit code.
///
/// Passphrases are NEVER included and the code is NEVER logged.
pub fn build_share_otp_email(
    locale: Locale,
    recipient: Email,
    share_title: &str,
    code: &str,
    expires_in_minutes: u64,
) -> EmailMessage {
    let (subject, heading, intro, expiry_note, ignore_note) = match locale {
        Locale::En => (
            format!("Your Distribuk verification code for \"{share_title}\""),
            "Email Verification Code",
            format!("Use the one-time 6-digit verification code below to access \"{share_title}\":"),
            format!("This code expires in {expires_in_minutes} minutes and can only be used once."),
            "If you did not request this code, you can safely ignore this email.",
        ),
        Locale::Es => (
            format!("Tu código de verificación de Distribuk para \"{share_title}\""),
            "Código de verificación por correo",
            format!("Usa el código de verificación de 6 dígitos de un solo uso para acceder a \"{share_title}\":"),
            format!("Este código caduca en {expires_in_minutes} minutos y solo puede utilizarse una vez."),
            "Si no solicitaste este código, puedes ignorar este correo de forma segura.",
        ),
        Locale::Fr => (
            format!("Votre code de vérification Distribuk pour « {share_title} »"),
            "Code de vérification par e-mail",
            format!("Utilisez le code de vérification unique à 6 chiffres ci-dessous pour accéder à « {share_title} » :"),
            format!("Ce code expire dans {expires_in_minutes} minutes et est à usage unique."),
            "Si vous n'avez pas demandé ce code, vous pouvez ignorer cet e-mail en toute sécurité.",
        ),
        Locale::De => (
            format!("Ihr Distribuk-Bestätigungscode für „{share_title}“"),
            "E-Mail-Bestätigungscode",
            format!("Verwenden Sie den folgenden einmaligen 6-stelligen Bestätigungscode für den Zugriff auf „{share_title}“:"),
            format!("Dieser Code läuft in {expires_in_minutes} Minuten ab und kann nur einmal verwendet werden."),
            "Falls Sie diesen Code nicht angefordert haben, können Sie diese E-Mail ignorieren.",
        ),
        Locale::Ja => (
            format!("Distribuk 認証コード:「{share_title}」"),
            "メール認証コード",
            format!("「{share_title}」にアクセスするには、以下の6桁のワンタイム認証コードを入力してください:"),
            format!("このコードの有効期限は {expires_in_minutes} 分間で、1回のみ使用できます。"),
            "このコードに心当たりがない場合は、このメールを無視してください。",
        ),
        Locale::Ar => (
            format!("رمز التحقق الخاص بك في Distribuk للمشاركة \"{share_title}\""),
            "رمز التحقق عبر البريد الإلكتروني",
            format!("استخدم رمز التحقق المكوّن من 6 أرقام لمرة واحدة أدناه للوصول إلى \"{share_title}\":"),
            format!("تنتهي صلاحية هذا الرمز خلال {expires_in_minutes} دقائق ولا يمكن استخدامه إلا مرة واحدة."),
            "إذا لم تطلب هذا الرمز، يمكنك تجاهل هذه الرسالة بأمان.",
        ),
    };

    let text_body = format!("{intro}\n\n{code}\n\n{expiry_note}\n\n{ignore_note}\n");
    let inner = format!(
        "<h2>{}</h2>\
         <p>{}</p>\
         <div dir=\"ltr\" style=\"unicode-bidi:isolate;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;\
          font-size:28px;font-weight:700;letter-spacing:0.25em;padding:14px 20px;margin:16px 0;\
          background:#ECFEFF;border:1px solid #A5F3FC;border-radius:10px;color:#0F5E6B;display:inline-block;\">{}</div>\
         <p>{}</p>\
         <p style=\"color:#475569;font-size:13px;\">{}</p>",
        escape_html(heading),
        escape_html(&intro),
        escape_html(code),
        escape_html(&expiry_note),
        escape_html(ignore_note),
    );

    EmailMessage {
        to: recipient,
        subject,
        text_body,
        html_body: wrap_html(locale, &inner),
        category: EmailCategory::ShareOtpCode,
    }
}
