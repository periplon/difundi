use distribuk_domain::{
    ComplianceJurisdiction, DataControllerInfo, LegalDocumentKind, Locale,
};

use crate::use_cases::LegalDocumentSection;

/// Builds fully localized title and section headings/paragraphs for all 6 legal documents
/// across all 6 officially supported locales (`En`, `Es`, `Fr`, `De`, `Ja`, `Ar`).
pub fn build_localized_legal_content(
    doc: LegalDocumentKind,
    locale: Locale,
    jurisdiction: ComplianceJurisdiction,
    ctrl: &DataControllerInfo,
    blob_backend_name: &str,
    email_provider_name: &str,
) -> (String, Vec<LegalDocumentSection>) {
    let rules = jurisdiction.jurisdiction_rules();
    let frameworks = rules.frameworks.join(", ");
    let reg_id = if ctrl.registration_id.is_empty() {
        match locale {
            Locale::En => "Not specified",
            Locale::Es => "No especificado",
            Locale::Fr => "Non spécifié",
            Locale::De => "Nicht angegeben",
            Locale::Ja => "未設定",
            Locale::Ar => "غير محدد",
        }
    } else {
        ctrl.registration_id.as_str()
    };
    let ret_desc = if ctrl.retention_max_days == 0 {
        match locale {
            Locale::En => "unlimited unless configured per share".to_owned(),
            Locale::Es => "ilimitado salvo configuración por enlace".to_owned(),
            Locale::Fr => "illimitée sauf configuration par partage".to_owned(),
            Locale::De => "unbegrenzt, sofern nicht pro Freigabe festgelegt".to_owned(),
            Locale::Ja => "共有ごとに設定しない限り無制限".to_owned(),
            Locale::Ar => "غير محدود ما لم يتم تحديده لكل مشاركة".to_owned(),
        }
    } else {
        let d = ctrl.retention_max_days;
        match locale {
            Locale::En => format!("{d} days maximum"),
            Locale::Es => format!("máximo de {d} días"),
            Locale::Fr => format!("{d} jours maximum"),
            Locale::De => format!("maximal {d} Tage"),
            Locale::Ja => format!("最大 {d} 日間"),
            Locale::Ar => format!("بحد أقصى {d} يوماً"),
        }
    };

    let title = localized_title(doc, locale).to_owned();
    let sections = match doc {
        LegalDocumentKind::Privacy => {
            privacy_sections(locale, jurisdiction, ctrl, reg_id, &ret_desc, &frameworks, rules.dsar_response_days, rules.age_of_digital_consent)
        }
        LegalDocumentKind::Terms => terms_sections(locale, ctrl, &ret_desc, rules.age_of_digital_consent),
        LegalDocumentKind::Cookies => cookies_sections(locale),
        LegalDocumentKind::Impressum => impressum_sections(locale, ctrl, reg_id),
        LegalDocumentKind::Accessibility => accessibility_sections(locale, ctrl),
        LegalDocumentKind::Subprocessors => {
            subprocessors_sections(locale, ctrl, blob_backend_name, email_provider_name)
        }
    };

    (title, sections)
}

fn localized_title(doc: LegalDocumentKind, locale: Locale) -> &'static str {
    match (doc, locale) {
        (LegalDocumentKind::Privacy, Locale::En) => "Privacy Policy",
        (LegalDocumentKind::Privacy, Locale::Es) => "Aviso de Privacidad",
        (LegalDocumentKind::Privacy, Locale::Fr) => "Politique de Confidentialité",
        (LegalDocumentKind::Privacy, Locale::De) => "Datenschutzerklärung",
        (LegalDocumentKind::Privacy, Locale::Ja) => "プライバシー通知",
        (LegalDocumentKind::Privacy, Locale::Ar) => "إشعار الخصوصية",

        (LegalDocumentKind::Terms, Locale::En) => "Terms of Service",
        (LegalDocumentKind::Terms, Locale::Es) => "Términos de Servicio",
        (LegalDocumentKind::Terms, Locale::Fr) => "Conditions d'Utilisation",
        (LegalDocumentKind::Terms, Locale::De) => "Nutzungsbedingungen",
        (LegalDocumentKind::Terms, Locale::Ja) => "利用規約",
        (LegalDocumentKind::Terms, Locale::Ar) => "شروط الخدمة",

        (LegalDocumentKind::Cookies, Locale::En) => "Cookie & Storage Policy",
        (LegalDocumentKind::Cookies, Locale::Es) => "Política de Cookies y Almacenamiento",
        (LegalDocumentKind::Cookies, Locale::Fr) => "Politique relative aux Cookies",
        (LegalDocumentKind::Cookies, Locale::De) => "Cookie- und Speicher-Richtlinie",
        (LegalDocumentKind::Cookies, Locale::Ja) => "Cookie・ストレージポリシー",
        (LegalDocumentKind::Cookies, Locale::Ar) => "سياسة ملفات تعريف الارتباط والتخزين",

        (LegalDocumentKind::Impressum, Locale::En) => "Legal Notice (Impressum)",
        (LegalDocumentKind::Impressum, Locale::Es) => "Aviso Legal (Impressum)",
        (LegalDocumentKind::Impressum, Locale::Fr) => "Mentions Légales (Impressum)",
        (LegalDocumentKind::Impressum, Locale::De) => "Impressum (DDG §5)",
        (LegalDocumentKind::Impressum, Locale::Ja) => "法的表示（Impressum）",
        (LegalDocumentKind::Impressum, Locale::Ar) => "الإشعار القانوني (Impressum)",

        (LegalDocumentKind::Accessibility, Locale::En) => "Accessibility Statement",
        (LegalDocumentKind::Accessibility, Locale::Es) => "Declaración de Accesibilidad",
        (LegalDocumentKind::Accessibility, Locale::Fr) => "Déclaration d'Accessibilité",
        (LegalDocumentKind::Accessibility, Locale::De) => "Erklärung zur Barrierefreiheit",
        (LegalDocumentKind::Accessibility, Locale::Ja) => "アクセシビリティ声明",
        (LegalDocumentKind::Accessibility, Locale::Ar) => "بيان إمكانية الوصول",

        (LegalDocumentKind::Subprocessors, Locale::En) => "Subprocessor & Infrastructure Register",
        (LegalDocumentKind::Subprocessors, Locale::Es) => "Registro de Subencargados e Infraestructura",
        (LegalDocumentKind::Subprocessors, Locale::Fr) => "Registre des Sous-Traitants",
        (LegalDocumentKind::Subprocessors, Locale::De) => "Auftragsverarbeiter-Verzeichnis",
        (LegalDocumentKind::Subprocessors, Locale::Ja) => "復委託先・インフラ一覧",
        (LegalDocumentKind::Subprocessors, Locale::Ar) => "سجل المعالجين الفرعيين والبنية التحتية",
    }
}

#[allow(clippy::too_many_arguments)]
fn privacy_sections(
    locale: Locale,
    jurisdiction: ComplianceJurisdiction,
    ctrl: &DataControllerInfo,
    reg_id: &str,
    ret_desc: &str,
    frameworks: &str,
    dsar_days: u16,
    consent_age: u8,
) -> Vec<LegalDocumentSection> {
    let j = jurisdiction.as_str();
    match locale {
        Locale::En => vec![
            LegalDocumentSection {
                id: "controller_identity".into(),
                heading: "1. Data Controller & Data Protection Officer".into(),
                paragraphs: vec![
                    format!("Controller: {} ({}). Registration: {}.", ctrl.name, ctrl.address, reg_id),
                    format!("Data Protection Officer: {} ({}). Supervisory Authority: {}.", ctrl.dpo_name, ctrl.dpo_email, ctrl.supervisory_authority),
                ],
            },
            LegalDocumentSection {
                id: "google_oauth_data".into(),
                heading: "2. Google OAuth2 Data Accessed & Ephemeral Token Handling".into(),
                paragraphs: vec![
                    "Distribuk authenticates users via Google OAuth 2.0 Authorization Code + PKCE (S256) requesting only non-sensitive OpenID Connect scopes: openid (sub), email (email, email_verified), and profile (name, picture). Distribuk does not request offline access or access to Google Drive, Gmail, Calendar, or Contacts.".into(),
                    "Your Google OAuth access_token is used strictly in memory for a single /v1/userinfo lookup during sign-in and is immediately discarded; it is never written to disk, cookies, or logs. Verified profile claims are stored encrypted at rest solely to manage your Distribuk vault, enforce recipient allowlists, and deliver transactional share or erasure notifications.".into(),
                ],
            },
            LegalDocumentSection {
                id: "google_limited_use".into(),
                heading: "3. Google API Services User Data Policy (Limited Use)".into(),
                paragraphs: vec![
                    "Distribuk's use and transfer to any other app of information received from Google APIs will adhere to the Google API Services User Data Policy (https://developers.google.com/terms/api-services-user-data-policy), including the Limited Use requirements.".into(),
                    "We never sell Google user data, never use it for advertising or behavioral profiling, never transfer it to data brokers, and strictly prohibit using Google user data or uploaded assets to develop, improve, or train generalized AI or ML models.".into(),
                ],
            },
            LegalDocumentSection {
                id: "security_and_residency".into(),
                heading: "4. Post-Quantum Encryption, Zero-Database Storage & Residency".into(),
                paragraphs: vec![
                    format!("Data residency region: {}. All files and metadata are encrypted at rest with hybrid ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) on plain files with zero database engines.", ctrl.data_residency_region),
                    format!("Configured share retention ceiling: {}. OAuth PKCE states expire within 10 minutes, sessions default to 24 hours (HttpOnly, SameSite=Lax, Secure on HTTPS), and tamper-evident audit logs are hash-chained with SHA-256 and signed with FIPS 204 ML-DSA-65.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "revocation_and_deletion".into(),
                heading: "5. Revoking Google Access & Account Erasure".into(),
                paragraphs: vec![
                    "You may revoke Distribuk's access to your Google account at any time via https://myaccount.google.com/permissions.".into(),
                    format!("You may permanently delete your account, Google identity claims, uploaded encrypted files, asset groups, share links, and active sessions in-app via Privacy & Rights (POST /api/privacy/erasure) or by contacting {}. Prior hash-chained security audit entries and anonymized consent receipts are retained solely for cryptographic integrity and legal compliance (GDPR Art. 17(3)(b)/(e)).", ctrl.dpo_email),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "6. Data Subject Rights & Global Privacy Control".into(),
                paragraphs: vec![
                    format!("Active regulatory frameworks ({j}): {frameworks}. Statutory DSAR response deadline: {dsar_days} calendar days. Minimum digital consent age: {consent_age}."),
                    "You may exercise Access/Portability (GET /api/privacy/export), Rectification (PATCH /api/privacy/profile), and Erasure (POST /api/privacy/erasure) directly in-app. Distribuk honors Sec-GPC: 1 globally and performs zero third-party tracking or sale of personal information.".into(),
                ],
            },
        ],
        Locale::Es => vec![
            LegalDocumentSection {
                id: "controller_identity".into(),
                heading: "1. Responsable del Tratamiento y Delegado de Protección de Datos".into(),
                paragraphs: vec![
                    format!("Responsable: {} ({}). Registro: {}.", ctrl.name, ctrl.address, reg_id),
                    format!("Delegado de Protección de Datos (DPO): {} ({}). Autoridad de control: {}.", ctrl.dpo_name, ctrl.dpo_email, ctrl.supervisory_authority),
                ],
            },
            LegalDocumentSection {
                id: "google_oauth_data".into(),
                heading: "2. Datos de Google OAuth2 y Gestión Efímera de Tokens".into(),
                paragraphs: vec![
                    "Distribuk autentica a los usuarios mediante Google OAuth 2.0 con PKCE (S256) solicitando únicamente los alcances OpenID Connect no sensibles: openid (sub), email (email, email_verified) y profile (name, picture). No solicita acceso sin conexión ni acceso a Google Drive, Gmail, Calendario ni Contactos.".into(),
                    "El access_token de Google se utiliza una sola vez en memoria para consultar /v1/userinfo y se descarta inmediatamente; nunca se almacena en disco, cookies ni registros.".into(),
                ],
            },
            LegalDocumentSection {
                id: "google_limited_use".into(),
                heading: "3. Política de Datos de Usuario de Google API (Uso Limitado)".into(),
                paragraphs: vec![
                    "El uso y la transferencia por parte de Distribuk a cualquier otra aplicación de la información recibida de las API de Google se ajustará a la Política de Datos de Usuario de los Servicios API de Google (https://developers.google.com/terms/api-services-user-data-policy), incluidos los requisitos de Uso Limitado.".into(),
                    "Nunca vendemos datos de Google, nunca los usamos para publicidad ni perfilado y prohibimos estrictamente su uso para entrenar modelos generales de IA o ML.".into(),
                ],
            },
            LegalDocumentSection {
                id: "security_and_residency".into(),
                heading: "4. Cifrado Poscuántico, Almacenamiento sin Base de Datos y Residencia".into(),
                paragraphs: vec![
                    format!("Región de residencia de datos: {}. Todos los archivos y metadatos se cifran en reposo con ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) en archivos planos sin bases de datos.", ctrl.data_residency_region),
                    format!("Límite de retención configurado para enlaces: {}. Los estados OAuth PKCE expiran en 10 minutos, las sesiones duran 24 horas por defecto y los registros de auditoría están encadenados con SHA-256 y firmados con FIPS 204 ML-DSA-65.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "revocation_and_deletion".into(),
                heading: "5. Revocación de Acceso de Google y Eliminación de Cuenta".into(),
                paragraphs: vec![
                    "Puedes revocar el acceso de Distribuk a tu cuenta de Google en cualquier momento en https://myaccount.google.com/permissions.".into(),
                    format!("Puedes eliminar permanentemente tu cuenta, archivos cifrados, grupos, enlaces y sesiones desde Privacidad y Derechos (POST /api/privacy/erasure) o escribiendo a {}. Los registros de auditoría encadenados previos y recibos de consentimiento anonimizados se conservan únicamente por integridad criptográfica y obligación legal (RGPD Art. 17.3).", ctrl.dpo_email),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "6. Derechos del Interesado y Global Privacy Control".into(),
                paragraphs: vec![
                    format!("Marcos normativos activos ({j}): {frameworks}. Plazo legal de respuesta DSAR: {dsar_days} días naturales. Edad mínima de consentimiento digital: {consent_age}."),
                    "Puedes ejercer los derechos de Acceso/Portabilidad (GET /api/privacy/export), Rectificación (PATCH /api/privacy/profile) y Supresión (POST /api/privacy/erasure) directamente en la aplicación. Distribuk respeta Sec-GPC: 1 a nivel global y no vende datos ni usa rastreadores de terceros.".into(),
                ],
            },
        ],
        Locale::Fr => vec![
            LegalDocumentSection {
                id: "controller_identity".into(),
                heading: "1. Responsable de Traitement et Délégué à la Protection des Données".into(),
                paragraphs: vec![
                    format!("Responsable : {} ({}). Immatriculation : {}.", ctrl.name, ctrl.address, reg_id),
                    format!("Délégué à la protection des données (DPO) : {} ({}). Autorité de contrôle : {}.", ctrl.dpo_name, ctrl.dpo_email, ctrl.supervisory_authority),
                ],
            },
            LegalDocumentSection {
                id: "google_oauth_data".into(),
                heading: "2. Données Google OAuth2 et Gestion Éphémère des Jetons".into(),
                paragraphs: vec![
                    "Distribuk authentifie les utilisateurs via Google OAuth 2.0 + PKCE (S256) en demandant uniquement les portées OpenID Connect non sensibles : openid (sub), email (email, email_verified) et profile (name, picture). Aucun accès hors ligne ni accès à Google Drive, Gmail, Agenda ou Contacts n'est demandé.".into(),
                    "Le jeton access_token Google est utilisé une seule fois en mémoire pour /v1/userinfo puis immédiatement détruit ; il n'est jamais enregistré sur disque, dans les cookies ou dans les journaux.".into(),
                ],
            },
            LegalDocumentSection {
                id: "google_limited_use".into(),
                heading: "3. Politique des Données Utilisateur des API Google (Utilisation Limitée)".into(),
                paragraphs: vec![
                    "L'utilisation et le transfert par Distribuk vers toute autre application des informations reçues des API Google respectent la Politique relative aux données utilisateur des services API Google (https://developers.google.com/terms/api-services-user-data-policy), y compris les exigences d'utilisation limitée.".into(),
                    "Nous ne vendons jamais vos données Google, ne les utilisons jamais à des fins publicitaires et interdisons strictement leur utilisation pour entraîner des modèles d'IA ou de ML généralistes.".into(),
                ],
            },
            LegalDocumentSection {
                id: "security_and_residency".into(),
                heading: "4. Chiffrement Post-Quantique, Stockage Sans Base de Données et Résidence".into(),
                paragraphs: vec![
                    format!("Région d'hébergement des données : {}. Tous les fichiers et métadonnées sont chiffrés au repos avec ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) sur des fichiers simples sans moteur de base de données.", ctrl.data_residency_region),
                    format!("Plafond de conservation configuré pour les partages : {}. Les états PKCE expirent après 10 minutes, les sessions durent 24 heures par défaut et les journaux d'audit sont chaînés en SHA-256 et signés avec FIPS 204 ML-DSA-65.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "revocation_and_deletion".into(),
                heading: "5. Révocation de l'Accès Google et Suppression du Compte".into(),
                paragraphs: vec![
                    "Vous pouvez révoquer l'accès de Distribuk à votre compte Google à tout moment via https://myaccount.google.com/permissions.".into(),
                    format!("Vous pouvez effacer définitivement votre compte, vos fichiers chiffrés, vos groupes, vos partages et vos sessions dans l'application (POST /api/privacy/erasure) ou en écrivant à {}. Les entrées d'audit chaînées antérieures et preuves de consentement anonymisées sont conservées uniquement pour l'intégrité cryptographique et les obligations légales (RGPD Art. 17(3)).", ctrl.dpo_email),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "6. Droits des Personnes Concernées et Global Privacy Control".into(),
                paragraphs: vec![
                    format!("Cadres réglementaires actifs ({j}) : {frameworks}. Délai légal de réponse DSAR : {dsar_days} jours calendaires. Âge minimal de consentement numérique : {consent_age} ans."),
                    "Vous pouvez exercer vos droits d'Accès/Portabilité (GET /api/privacy/export), de Rectification (PATCH /api/privacy/profile) et d'Effacement (POST /api/privacy/erasure) directement dans l'application. Distribuk respecte globalement le signal Sec-GPC: 1 et n'effectue aucun suivi publicitaire tiers.".into(),
                ],
            },
        ],
        Locale::De => vec![
            LegalDocumentSection {
                id: "controller_identity".into(),
                heading: "1. Verantwortlicher und Datenschutzbeauftragter".into(),
                paragraphs: vec![
                    format!("Verantwortlicher: {} ({}). Handelsregister/Kennung: {}.", ctrl.name, ctrl.address, reg_id),
                    format!("Datenschutzbeauftragter: {} ({}). Aufsichtsbehörde: {}.", ctrl.dpo_name, ctrl.dpo_email, ctrl.supervisory_authority),
                ],
            },
            LegalDocumentSection {
                id: "google_oauth_data".into(),
                heading: "2. Google-OAuth2-Daten und flüchtige Token-Verarbeitung".into(),
                paragraphs: vec![
                    "Distribuk authentifiziert Nutzer per Google OAuth 2.0 + PKCE (S256) ausschließlich mit den nicht-sensiblen OpenID-Connect-Scopes openid (sub), email (email, email_verified) und profile (name, picture). Es wird kein Offline-Zugriff und kein Zugriff auf Google Drive, Gmail, Kalender oder Kontakte angefordert.".into(),
                    "Das Google-access_token wird ausschließlich einmalig im Arbeitsspeicher für /v1/userinfo verwendet und sofort verworfen; es wird weder auf Festplatte noch in Cookies oder Protokollen gespeichert.".into(),
                ],
            },
            LegalDocumentSection {
                id: "google_limited_use".into(),
                heading: "3. Google API Services User Data Policy (Limited Use)".into(),
                paragraphs: vec![
                    "Die Nutzung und Weitergabe von über Google-APIs empfangenen Informationen durch Distribuk entspricht strikt der Google API Services User Data Policy (https://developers.google.com/terms/api-services-user-data-policy) einschließlich der Limited-Use-Anforderungen.".into(),
                    "Wir verkaufen niemals Google-Nutzerdaten, nutzen sie nie für Werbung oder Profiling und untersagen strikt deren Verwendung zum Training allgemeiner KI- oder ML-Modelle.".into(),
                ],
            },
            LegalDocumentSection {
                id: "security_and_residency".into(),
                heading: "4. Post-Quanten-Verschlüsselung, Datenbankfreie Speicherung & Datenresidenz".into(),
                paragraphs: vec![
                    format!("Datenresidenz-Region: {}. Alle Dateien und Metadaten werden ruhend mit hybridem ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) in reinen Dateien ohne Datenbank-Engine verschlüsselt.", ctrl.data_residency_region),
                    format!("Konfigurierte maximale Aufbewahrungsdauer für Freigaben: {}. OAuth-PKCE-Zustände verfallen nach 10 Minuten, Sitzungen standardmäßig nach 24 Stunden, und manipulationssichere Audit-Protokolle sind per SHA-256 verkettet und mit FIPS 204 ML-DSA-65 signiert.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "revocation_and_deletion".into(),
                heading: "5. Widerruf des Google-Zugriffs & Kontolöschung".into(),
                paragraphs: vec![
                    "Sie können den Zugriff von Distribuk auf Ihr Google-Konto jederzeit unter https://myaccount.google.com/permissions widerrufen.".into(),
                    format!("Sie können Ihr Konto, verschlüsselte Dateien, Gruppen, Freigaben und aktive Sitzungen jederzeit in der App (POST /api/privacy/erasure) oder per E-Mail an {} dauerhaft löschen. Vorherige verkettete Sicherheits-Audit-Einträge und anonymisierte Einwilligungsnachweise bleiben ausschließlich zur kryptografischen Integrität und gesetzlichen Nachweispflicht (DSGVO Art. 17 Abs. 3) erhalten.", ctrl.dpo_email),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "6. Betroffenenrechte und Global Privacy Control".into(),
                paragraphs: vec![
                    format!("Aktive Rechtsrahmen ({j}): {frameworks}. Gesetzliche DSAR-Antwortfrist: {dsar_days} Kalendertage. Mindestalter für digitale Einwilligung: {consent_age} Jahre."),
                    "Sie können Auskunft/Datenübertragbarkeit (GET /api/privacy/export), Berichtigung (PATCH /api/privacy/profile) und Löschung (POST /api/privacy/erasure) direkt in der Anwendung ausüben. Distribuk respektiert Sec-GPC: 1 weltweit und setzt keinerlei Drittanbieter-Tracker ein.".into(),
                ],
            },
        ],
        Locale::Ja => vec![
            LegalDocumentSection {
                id: "controller_identity".into(),
                heading: "1. データ管理者およびデータ保護責任者（DPO）".into(),
                paragraphs: vec![
                    format!("データ管理者: {}（{}）。登録番号: {}。", ctrl.name, ctrl.address, reg_id),
                    format!("データ保護責任者: {}（{}）。監督機関: {}。", ctrl.dpo_name, ctrl.dpo_email, ctrl.supervisory_authority),
                ],
            },
            LegalDocumentSection {
                id: "google_oauth_data".into(),
                heading: "2. Google OAuth2 で取得するデータと一時トークン処理".into(),
                paragraphs: vec![
                    "Distribuk は Google OAuth 2.0（認可コード + PKCE S256）により、最小限の OpenID Connect スコープである openid（sub）、email（email・email_verified）、profile（name・picture）のみを要求します。Google Drive、Gmail、カレンダー、連絡先へのアクセスやリフレッシュトークンは一切要求しません。".into(),
                    "Google の access_token はサインイン時の /v1/userinfo 照会にメモリ上で一度だけ使用され直ちに破棄されます。ディスク、Cookie、ログへは一切保存されません。".into(),
                ],
            },
            LegalDocumentSection {
                id: "google_limited_use".into(),
                heading: "3. Google API サービス ユーザーデータ ポリシー（限定使用要件）".into(),
                paragraphs: vec![
                    "Google API から受け取った情報の Distribuk による使用および他アプリへの転送は、限定使用（Limited Use）要件を含め Google API サービス ユーザーデータ ポリシー（https://developers.google.com/terms/api-services-user-data-policy）を厳格に遵守します。".into(),
                    "Google ユーザーデータの販売、広告配信や行動ターゲティング、データブローカーへの提供、および汎用 AI・ML モデルの学習への利用は一切行いません。".into(),
                ],
            },
            LegalDocumentSection {
                id: "security_and_residency".into(),
                heading: "4. 耐量子暗号・データベースレス保存・データ保管地域".into(),
                paragraphs: vec![
                    format!("データ保管地域: {}。すべてのファイルとメタデータはデータベースを使用せず、ハイブリッド ML-KEM-1024 + X25519 + AES-256-GCM（PqEnvelopeV1）で暗号化されたファイルとして保存されます。", ctrl.data_residency_region),
                    format!("共有リンクの最大保持期間上限: {}。OAuth PKCE 状態は10分で自動失効し、セッションは既定24時間、改ざん検知可能な監査ログは SHA-256 ハッシュチェーンおよび FIPS 204 ML-DSA-65 署名で保護されています。", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "revocation_and_deletion".into(),
                heading: "5. Google アクセス権限の取り消しとアカウント完全消去".into(),
                paragraphs: vec![
                    "https://myaccount.google.com/permissions からいつでも Distribuk の Google アクセス権限を取り消すことができます。".into(),
                    format!("アプリ内の「プライバシーと権利」（POST /api/privacy/erasure）または {} への連絡により、アカウント情報・暗号化ファイル・グループ・共有リンク・セッションを即時に完全消去できます。暗号整合性および法令遵守のため、既存のハッシュ連鎖監査記録および匿名化済み同意証跡のみ保持されます。", ctrl.dpo_email),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "6. データ主体の権利と Global Privacy Control（Sec-GPC）".into(),
                paragraphs: vec![
                    format!("適用法令プロファイル（{j}）: {frameworks}。法定開示請求対応期限: {dsar_days} 日。デジタル同意の最低年齢: {consent_age} 歳。"),
                    "アプリ内から直接、データエクスポート（GET /api/privacy/export）、訂正（PATCH /api/privacy/profile）、消去（POST /api/privacy/erasure）を実行できます。Distribuk は Sec-GPC: 1 を全地域で尊重し、第三者トラッカーや個人情報の販売を一切行いません。".into(),
                ],
            },
        ],
        Locale::Ar => vec![
            LegalDocumentSection {
                id: "controller_identity".into(),
                heading: "1. مراقب البيانات ومسؤول حماية البيانات".into(),
                paragraphs: vec![
                    format!("مراقب البيانات: {} ({}). رقم التسجيل: {}.", ctrl.name, ctrl.address, reg_id),
                    format!("مسؤول حماية البيانات (DPO): {} ({}). الجهة الإشرافية: {}.", ctrl.dpo_name, ctrl.dpo_email, ctrl.supervisory_authority),
                ],
            },
            LegalDocumentSection {
                id: "google_oauth_data".into(),
                heading: "2. بيانات Google OAuth2 ومعالجة الرموز المؤقتة".into(),
                paragraphs: vec![
                    "يصادق Distribuk المستخدمين عبر Google OAuth 2.0 مع PKCE (S256) طالباً فقط نطاقات OpenID Connect غير الحساسة: openid (sub) و email (email و email_verified) و profile (name و picture). لا يطلب التطبيق وصولاً دون اتصال أو وصولاً إلى Google Drive أو Gmail أو التقويم أو جهات الاتصال.".into(),
                    "يُستخدم رمز access_token الخاص بـ Google مرة واحدة في الذاكرة فقط لطلب /v1/userinfo ثم يُحذف فوراً؛ ولا يُخزن أبداً على القرص أو في ملفات تعريف الارتباط أو السجلات.".into(),
                ],
            },
            LegalDocumentSection {
                id: "google_limited_use".into(),
                heading: "3. سياسة بيانات المستخدم لخدمات Google API (الاستخدام المحدود)".into(),
                paragraphs: vec![
                    "يلتزم استخدام Distribuk للمعلومات المستلمة من واجهات Google API ونقلها إلى أي تطبيق آخر بسياسة بيانات المستخدم لخدمات Google API (https://developers.google.com/terms/api-services-user-data-policy)، بما في ذلك متطلبات الاستخدام المحدود.".into(),
                    "نحن لا نبيع بيانات مستخدمي Google أبداً، ولا نستخدمها للإعلانات أو التتبع السلوكي، ونحظر تماماً استخدامها لتدريب نماذج الذكاء الاصطناعي أو التعلم الآلي العامة.".into(),
                ],
            },
            LegalDocumentSection {
                id: "security_and_residency".into(),
                heading: "4. التشفير ما بعد الكمي والتخزين دون قواعد بيانات ومكان الإقامة".into(),
                paragraphs: vec![
                    format!("منطقة إقامة البيانات: {}. يتم تشفير جميع الملفات والبيانات الوصفية أثناء التخزين باستخدام ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) في ملفات مستقلة دون أي محرك قاعدة بيانات.", ctrl.data_residency_region),
                    format!("الحد الأقصى لفترة الاحتفاظ بالمشاركات: {}. تنتهي صلاحية حالات OAuth PKCE خلال 10 دقائق والجلسات خلال 24 ساعة افتراضياً، وسجلات التدقيق متسلسلة عبر SHA-256 وموقعة رقمياً بواسطة FIPS 204 ML-DSA-65.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "revocation_and_deletion".into(),
                heading: "5. إلغاء وصول Google وحذف الحساب نهائياً".into(),
                paragraphs: vec![
                    "يمكنك إلغاء وصول Distribuk إلى حسابك في Google في أي وقت عبر https://myaccount.google.com/permissions.".into(),
                    format!("يمكنك حذف حسابك وملفاتك المشفرة ومجموعاتك وروابط المشاركة وجلساتك نهائياً داخل التطبيق عبر الخصوصية والحقوق (POST /api/privacy/erasure) أو بالتواصل مع {}. يُحتفظ فقط بسجلات التدقيق المتسلسلة السابقة وإيصالات الموافقة مجهولة الهوية للحفاظ على السلامة التشفيرية والامتثال القانوني.", ctrl.dpo_email),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "6. حقوق أصحاب البيانات وإشارة الخصوصية العالمية (Sec-GPC)".into(),
                paragraphs: vec![
                    format!("الأطر التنظيمية النشطة ({j}): {frameworks}. المهلة القانونية للرد على الطلبات: {dsar_days} يوماً. الحد الأدنى لسن الموافقة الرقمية: {consent_age} عاماً."),
                    "يمكنك ممارسة حقوق الوصول والنقل (GET /api/privacy/export) والتصحيح (PATCH /api/privacy/profile) والمحو الكامل (POST /api/privacy/erasure) مباشرة داخل التطبيق. يحترم Distribuk إشارة Sec-GPC: 1 عالمياً ولا يستخدم أي أدوات تتبع خارجية.".into(),
                ],
            },
        ],
    }
}

fn terms_sections(
    locale: Locale,
    ctrl: &DataControllerInfo,
    ret_desc: &str,
    consent_age: u8,
) -> Vec<LegalDocumentSection> {
    match locale {
        Locale::En => vec![
            LegalDocumentSection {
                id: "service_and_eligibility".into(),
                heading: "1. Acceptance, Service Scope & Eligibility".into(),
                paragraphs: vec![
                    format!("By using Distribuk, you agree to these Terms of Service and acknowledge our Privacy Policy. You must meet the minimum digital consent age in your jurisdiction ({consent_age} years under the active profile) and hold a verified Google account to create an authenticated vault."),
                ],
            },
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "2. Acceptable Use & Encrypted Asset Sharing".into(),
                paragraphs: vec![
                    "You retain full ownership of uploaded assets and are responsible for holding lawful rights to share them. Illegal content, CSAM, malware, phishing, copyright infringement, and attempts to bypass quotas, rate limits, or cryptographic controls are strictly prohibited.".into(),
                    format!("Active retention ceiling for created shares: {ret_desc}. Distribuk is a controlled encrypted transfer vault — not a permanent archival backup — and expired, revoked, or erased assets are permanently irrecoverable."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "3. Notice-and-Action Reporting (EU DSA Art. 16 / DMCA)".into(),
                paragraphs: vec![
                    "Anyone may report allegedly illegal or infringing shares via POST /api/compliance/abuse-reports. Receipt is acknowledged electronically when a reporter email is provided, and substantiated violations may result in immediate share revocation or account termination.".into(),
                ],
            },
            LegalDocumentSection {
                id: "termination_and_disclaimers".into(),
                heading: "4. Termination, Disclaimers & Governing Law".into(),
                paragraphs: vec![
                    "You may terminate your account and erase all data anytime via POST /api/privacy/erasure and revoke Google access at https://myaccount.google.com/permissions.".into(),
                    format!("To the fullest extent permitted by law, Distribuk is provided 'AS IS' without warranties, and liability for indirect or data-loss damages is excluded where lawful. Operator: {} ({}). Legal contact: {}.", ctrl.name, ctrl.address, ctrl.dpo_email),
                ],
            },
        ],
        Locale::Es => vec![
            LegalDocumentSection {
                id: "service_and_eligibility".into(),
                heading: "1. Aceptación, Alcance del Servicio y Elegibilidad".into(),
                paragraphs: vec![
                    format!("Al utilizar Distribuk aceptas estos Términos de Servicio y nuestra Política de Privacidad. Debes cumplir la edad mínima de consentimiento digital ({consent_age} años según el perfil activo) y contar con una cuenta de Google verificada."),
                ],
            },
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "2. Uso Aceptable e Intercambio Cifrado de Activos".into(),
                paragraphs: vec![
                    "Conservas la titularidad total de tus archivos y eres responsable de contar con derechos legítimos para compartirlos. Se prohíbe estrictamente el contenido ilícito, malware, phishing, la infracción de derechos de autor y cualquier intento de eludir cuotas o controles de seguridad.".into(),
                    format!("Límite de retención activo para enlaces creados: {ret_desc}. Distribuk es un servicio de transferencia cifrada, no una copia de seguridad permanente; los datos expirados o eliminados son irrecuperables."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "3. Notificación y Acción (Art. 16 DSA UE / DMCA)".into(),
                paragraphs: vec![
                    "Cualquier persona puede denunciar enlaces presuntamente ilícitos o infractores mediante POST /api/compliance/abuse-reports. Se envía acuse de recibo electrónico si se proporciona un correo.".into(),
                ],
            },
            LegalDocumentSection {
                id: "termination_and_disclaimers".into(),
                heading: "4. Terminación, Exenciones de Responsabilidad y Ley Aplicable".into(),
                paragraphs: vec![
                    "Puedes eliminar tu cuenta en cualquier momento mediante POST /api/privacy/erasure y revocar el acceso de Google en https://myaccount.google.com/permissions.".into(),
                    format!("En la máxima medida permitida por la ley, Distribuk se ofrece 'TAL CUAL' sin garantías implícitas. Operador: {} ({}). Contacto legal: {}.", ctrl.name, ctrl.address, ctrl.dpo_email),
                ],
            },
        ],
        Locale::Fr => vec![
            LegalDocumentSection {
                id: "service_and_eligibility".into(),
                heading: "1. Acceptation, Portée du Service et Éligibilité".into(),
                paragraphs: vec![
                    format!("En utilisant Distribuk, vous acceptez les présentes Conditions d'Utilisation et notre Politique de Confidentialité. Vous devez avoir l'âge minimal de consentement numérique ({consent_age} ans selon le profil actif) et disposer d'un compte Google vérifié."),
                ],
            },
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "2. Utilisation Acceptable et Partage Chiffré".into(),
                paragraphs: vec![
                    "Vous conservez l'entière propriété de vos fichiers et garantissez disposer des droits légaux pour les partager. Les contenus illicites, logiciels malveillants, hameçonnage et atteintes aux droits d'auteur sont strictement interdits.".into(),
                    format!("Plafond de conservation actif pour les partages créés : {ret_desc}. Distribuk est un service de transfert chiffré, non un archivage permanent ; les données expirées ou effacées sont irrécupérables."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "3. Signalement et Action (Art. 16 DSA UE / DMCA)".into(),
                paragraphs: vec![
                    "Toute personne peut signaler un partage présumé illicite via POST /api/compliance/abuse-reports. Un accusé de réception électronique est transmis lorsqu'une adresse e-mail est fournie.".into(),
                ],
            },
            LegalDocumentSection {
                id: "termination_and_disclaimers".into(),
                heading: "4. Résiliation, Clauses de Non-Responsabilité et Droit Applicable".into(),
                paragraphs: vec![
                    "Vous pouvez supprimer votre compte à tout moment via POST /api/privacy/erasure et révoquer l'accès Google sur https://myaccount.google.com/permissions.".into(),
                    format!("Dans toute la mesure permise par la loi, Distribuk est fourni « EN L'ÉTAT » sans garantie. Opérateur : {} ({}). Contact juridique : {}.", ctrl.name, ctrl.address, ctrl.dpo_email),
                ],
            },
        ],
        Locale::De => vec![
            LegalDocumentSection {
                id: "service_and_eligibility".into(),
                heading: "1. Geltungsbereich, Leistungsbeschreibung & Nutzungsvoraussetzungen".into(),
                paragraphs: vec![
                    format!("Mit der Nutzung von Distribuk stimmen Sie diesen Nutzungsbedingungen und unserer Datenschutzerklärung zu. Sie müssen das Mindestalter für digitale Einwilligung ({consent_age} Jahre im aktiven Profil) erfüllen und über ein verifiziertes Google-Konto verfügen."),
                ],
            },
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "2. Zulässige Nutzung und verschlüsselter Dateiaustausch".into(),
                paragraphs: vec![
                    "Sie behalten alle Rechte an Ihren hochgeladenen Dateien und versichern, über die erforderlichen Nutzungsrechte zu verfügen. Rechtswidrige Inhalte, Schadsoftware, Phishing und Urheberrechtsverletzungen sind streng untersagt.".into(),
                    format!("Aktive maximale Aufbewahrungsfrist für erstellte Freigaben: {ret_desc}. Distribuk ist ein sicherer Übertragungsdienst, kein dauerhaftes Archiv; abgelaufene oder gelöschte Daten sind unwiderruflich entfernt."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "3. Melde- und Abhilfeverfahren (Art. 16 EU-DSA / DMCA)".into(),
                paragraphs: vec![
                    "Jede Person kann mutmaßlich rechtswidrige Freigaben über POST /api/compliance/abuse-reports melden. Bei Angabe einer E-Mail-Adresse erfolgt eine elektronische Eingangsbestätigung.".into(),
                ],
            },
            LegalDocumentSection {
                id: "termination_and_disclaimers".into(),
                heading: "4. Kündigung, Haftungsausschluss & Anwendbares Recht".into(),
                paragraphs: vec![
                    "Sie können Ihr Konto jederzeit über POST /api/privacy/erasure löschen und den Google-Zugriff unter https://myaccount.google.com/permissions widerrufen.".into(),
                    format!("Soweit gesetzlich zulässig, wird Distribuk ohne Gewährleistung bereitgestellt; zwingende Verbraucherrechte bleiben unberührt. Betreiber: {} ({}). Rechtskontakt: {}.", ctrl.name, ctrl.address, ctrl.dpo_email),
                ],
            },
        ],
        Locale::Ja => vec![
            LegalDocumentSection {
                id: "service_and_eligibility".into(),
                heading: "1. 規約への同意・サービス範囲・利用資格".into(),
                paragraphs: vec![
                    format!("Distribuk を利用することで、本利用規約に同意しプライバシーポリシーを確認したものとみなされます。適用プロファイルのデジタル同意最低年齢（{consent_age} 歳）を満たし、確認済みの Google アカウントを保有している必要があります。"),
                ],
            },
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "2. 利用ルールと暗号化アセット共有".into(),
                paragraphs: vec![
                    "アップロードしたファイルの権利は利用者に帰属し、適法に共有する権利を有する責任があります。違法コンテンツ、マルウェア、フィッシング、著作権侵害、制限の回避行為は厳禁です。".into(),
                    format!("作成される共有リンクの保持期間上限: {ret_desc}。Distribuk は期限付きの安全な転送基盤であり恒久バックアップではありません。期限切れまたは削除されたデータは復元できません。"),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "3. 通報および対応手続（EU DSA 第16条 / DMCA）".into(),
                paragraphs: vec![
                    "違法または権利侵害の疑いがある共有は POST /api/compliance/abuse-reports から誰でも通報できます。メールアドレスが指定された場合は電子的に受付確認を通知します。".into(),
                ],
            },
            LegalDocumentSection {
                id: "termination_and_disclaimers".into(),
                heading: "4. 解約・免責事項・準拠法".into(),
                paragraphs: vec![
                    "利用者は POST /api/privacy/erasure からいつでもアカウントを消去でき、https://myaccount.google.com/permissions から Google アクセス権限を取り消せます。".into(),
                    format!("法令の許す最大限の範囲で Distribuk は「現状有姿」で提供されます。運営者: {}（{}）。法務連絡先: {}。", ctrl.name, ctrl.address, ctrl.dpo_email),
                ],
            },
        ],
        Locale::Ar => vec![
            LegalDocumentSection {
                id: "service_and_eligibility".into(),
                heading: "1. القبول ونطاق الخدمة والأهلية".into(),
                paragraphs: vec![
                    format!("باستخدام Distribuk فإنك توافق على شروط الخدمة هذه وتقر بسياسة الخصوصية. يجب أن تستوفي الحد الأدنى لسن الموافقة الرقمية ({consent_age} عاماً وفق الملف النشط) وأن تمتلك حساب Google موثّقاً."),
                ],
            },
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "2. الاستخدام المقبول ومشاركة الأصول المشفرة".into(),
                paragraphs: vec![
                    "تحتفظ بالملكية الكاملة لملفاتك المرفوعة وتتحمل مسؤولية امتلاك الحقوق القانونية لمشاركتها. يُحظر تماماً المحتوى غير القانوني والبرمجيات الخبيثة والتصيد وانتهاك حقوق الملكية الفكرية وتجاوز حدود الأمان.".into(),
                    format!("الحد الأقصى النشط للاحتفاظ بالمشاركات المنشأة: {ret_desc}. يُعد Distribuk خدمة نقل مشفر وليست خدمة نسخ احتياطي دائم؛ ولا يمكن استعادة البيانات المنتهية أو المحذوفة."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "3. الإبلاغ واتخاذ الإجراء (المادة 16 من DSA الأوروبي / DMCA)".into(),
                paragraphs: vec![
                    "يمكن لأي شخص الإبلاغ عن مشاركات يُشتبه في عدم قانونيتها عبر POST /api/compliance/abuse-reports، ويتم إرسال إشعار استلام إلكتروني عند تقديم البريد الإلكتروني.".into(),
                ],
            },
            LegalDocumentSection {
                id: "termination_and_disclaimers".into(),
                heading: "4. الإنهاء وإخلاء المسؤولية والقانون الواجب التطبيق".into(),
                paragraphs: vec![
                    "يمكنك إنهاء حسابك وحذف جميع بياناتك في أي وقت عبر POST /api/privacy/erasure وإلغاء وصول Google عبر https://myaccount.google.com/permissions.".into(),
                    format!("إلى أقصى حد يسمح به القانون، تُقدّم خدمة Distribuk «كما هي» دون ضمانات ضمنية. المشغّل: {} ({}). جهة الاتصال القانونية: {}.", ctrl.name, ctrl.address, ctrl.dpo_email),
                ],
            },
        ],
    }
}

fn cookies_sections(locale: Locale) -> Vec<LegalDocumentSection> {
    match locale {
        Locale::En => vec![
            LegalDocumentSection {
                id: "strictly_necessary".into(),
                heading: "1. Strictly Necessary Cookies & Accessibility Storage".into(),
                paragraphs: vec![
                    "Distribuk sets only strictly necessary first-party storage for authentication (distribuk_session), proof-of-consent (distribuk_consent_id), interface language (distribuk_locale), jurisdiction preview (distribuk_jurisdiction), and WCAG accessibility settings (distribuk_a11y_prefs in localStorage).".into(),
                ],
            },
            LegalDocumentSection {
                id: "gpc_and_withdrawal".into(),
                heading: "2. Global Privacy Control (Sec-GPC: 1) & Consent Withdrawal".into(),
                paragraphs: vec![
                    "Distribuk uses zero third-party advertising or analytics trackers. When Sec-GPC: 1 is present, all non-essential categories (preferences, diagnostics) are unconditionally disabled. You may withdraw consent at any time via POST /api/compliance/consent/withdraw.".into(),
                ],
            },
        ],
        Locale::Es => vec![
            LegalDocumentSection {
                id: "strictly_necessary".into(),
                heading: "1. Cookies Estrictamente Necesarias y Almacenamiento de Accesibilidad".into(),
                paragraphs: vec![
                    "Distribuk utiliza únicamente almacenamiento propio estrictamente necesario para la autenticación (distribuk_session), prueba de consentimiento (distribuk_consent_id), idioma (distribuk_locale), jurisdicción (distribuk_jurisdiction) y ajustes de accesibilidad WCAG (distribuk_a11y_prefs en localStorage).".into(),
                ],
            },
            LegalDocumentSection {
                id: "gpc_and_withdrawal".into(),
                heading: "2. Global Privacy Control (Sec-GPC: 1) y Retirada del Consentimiento".into(),
                paragraphs: vec![
                    "Distribuk no utiliza rastreadores publicitarios ni analíticos de terceros. Cuando se detecta Sec-GPC: 1, todas las categorías no esenciales se desactivan automáticamente. Puedes retirar tu consentimiento en cualquier momento mediante POST /api/compliance/consent/withdraw.".into(),
                ],
            },
        ],
        Locale::Fr => vec![
            LegalDocumentSection {
                id: "strictly_necessary".into(),
                heading: "1. Cookies Strictement Nécessaires et Accessibilité".into(),
                paragraphs: vec![
                    "Distribuk n'utilise que des éléments strictement nécessaires : authentification (distribuk_session), preuve de consentement (distribuk_consent_id), langue (distribuk_locale), juridiction (distribuk_jurisdiction) et préférences d'accessibilité WCAG (distribuk_a11y_prefs dans localStorage).".into(),
                ],
            },
            LegalDocumentSection {
                id: "gpc_and_withdrawal".into(),
                heading: "2. Global Privacy Control (Sec-GPC: 1) et Retrait du Consentement".into(),
                paragraphs: vec![
                    "Distribuk n'utilise aucun traceur publicitaire ou analytique tiers. En présence de l'en-tête Sec-GPC: 1, toutes les catégories non essentielles sont désactivées sans condition. Vous pouvez retirer votre consentement à tout moment via POST /api/compliance/consent/withdraw.".into(),
                ],
            },
        ],
        Locale::De => vec![
            LegalDocumentSection {
                id: "strictly_necessary".into(),
                heading: "1. Technisch notwendige Cookies & Barrierefreiheits-Speicher (TDDDG §25)".into(),
                paragraphs: vec![
                    "Distribuk verwendet ausschließlich technisch notwendige Erstanbieter-Speicherungen für Authentifizierung (distribuk_session), Einwilligungsnachweis (distribuk_consent_id), Sprache (distribuk_locale), Rechtsraum (distribuk_jurisdiction) sowie WCAG-Barrierefreiheitseinstellungen (distribuk_a11y_prefs im localStorage).".into(),
                ],
            },
            LegalDocumentSection {
                id: "gpc_and_withdrawal".into(),
                heading: "2. Global Privacy Control (Sec-GPC: 1) und Widerruf".into(),
                paragraphs: vec![
                    "Distribuk verwendet keinerlei Werbe- oder Analyse-Tracker von Drittanbietern. Bei aktivem Sec-GPC: 1 werden alle nicht wesentlichen Kategorien automatisch deaktiviert. Sie können Ihre Einwilligung jederzeit über POST /api/compliance/consent/withdraw widerrufen.".into(),
                ],
            },
        ],
        Locale::Ja => vec![
            LegalDocumentSection {
                id: "strictly_necessary".into(),
                heading: "1. 必須 Cookie およびアクセシビリティ設定ストレージ".into(),
                paragraphs: vec![
                    "Distribuk は認証（distribuk_session）、同意証明（distribuk_consent_id）、表示言語（distribuk_locale）、法域設定（distribuk_jurisdiction）、および WCAG アクセシビリティ設定（localStorage 内の distribuk_a11y_prefs）のためにのみ厳密に必要なファーストパーティ保存を使用します。".into(),
                ],
            },
            LegalDocumentSection {
                id: "gpc_and_withdrawal".into(),
                heading: "2. Global Privacy Control（Sec-GPC: 1）と同意の撤回".into(),
                paragraphs: vec![
                    "Distribuk は第三者の広告・分析トラッカーを一切使用しません。Sec-GPC: 1 が送信された場合、すべての非必須カテゴリは自動的に無効化されます。同意は POST /api/compliance/consent/withdraw からいつでも撤回できます。".into(),
                ],
            },
        ],
        Locale::Ar => vec![
            LegalDocumentSection {
                id: "strictly_necessary".into(),
                heading: "1. ملفات تعريف الارتباط الضرورية وتخزين إمكانية الوصول".into(),
                paragraphs: vec![
                    "يستخدم Distribuk فقط التخزين الضروري للطرف الأول للمصادقة (distribuk_session) وإثبات الموافقة (distribuk_consent_id) ولغة الواجهة (distribuk_locale) والاختصاص القضائي (distribuk_jurisdiction) وإعدادات إمكانية الوصول WCAG (distribuk_a11y_prefs في localStorage).".into(),
                ],
            },
            LegalDocumentSection {
                id: "gpc_and_withdrawal".into(),
                heading: "2. إشارة الخصوصية العالمية (Sec-GPC: 1) وسحب الموافقة".into(),
                paragraphs: vec![
                    "لا يستخدم Distribuk أي أدوات تتبع إعلانية أو تحليلية خارجية. عند وجود Sec-GPC: 1 يتم تعطيل جميع الفئات غير الضرورية تلقائياً. يمكنك سحب موافقتك في أي وقت عبر POST /api/compliance/consent/withdraw.".into(),
                ],
            },
        ],
    }
}

fn impressum_sections(
    locale: Locale,
    ctrl: &DataControllerInfo,
    reg_id: &str,
) -> Vec<LegalDocumentSection> {
    match locale {
        Locale::En => vec![LegalDocumentSection {
            id: "provider_identification".into(),
            heading: "1. Provider Identification (DDG §5 / FADP)".into(),
            paragraphs: vec![
                format!("Operator: {}", ctrl.name),
                format!("Address: {}", ctrl.address),
                format!("Commercial Register / Tax ID: {reg_id}"),
                format!("Privacy / Legal Contact: {} <{}>", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::Es => vec![LegalDocumentSection {
            id: "provider_identification".into(),
            heading: "1. Identificación del Prestador (DDG §5 / FADP)".into(),
            paragraphs: vec![
                format!("Operador: {}", ctrl.name),
                format!("Dirección: {}", ctrl.address),
                format!("Registro Mercantil / NIF: {reg_id}"),
                format!("Contacto legal / privacidad: {} <{}>", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::Fr => vec![LegalDocumentSection {
            id: "provider_identification".into(),
            heading: "1. Identification de l'Éditeur (DDG §5 / LPD)".into(),
            paragraphs: vec![
                format!("Exploitant : {}", ctrl.name),
                format!("Adresse : {}", ctrl.address),
                format!("Registre du commerce / ID : {reg_id}"),
                format!("Contact juridique / confidentialité : {} <{}>", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::De => vec![LegalDocumentSection {
            id: "provider_identification".into(),
            heading: "1. Anbieterkennzeichnung gemäß § 5 DDG / revDSG".into(),
            paragraphs: vec![
                format!("Diensteanbieter: {}", ctrl.name),
                format!("Anschrift: {}", ctrl.address),
                format!("Handelsregister / USt-IdNr.: {reg_id}"),
                format!("Datenschutz- und Rechtskontakt: {} <{}>", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::Ja => vec![LegalDocumentSection {
            id: "provider_identification".into(),
            heading: "1. 運営者情報（DDG 第5条 / FADP）".into(),
            paragraphs: vec![
                format!("運営者: {}", ctrl.name),
                format!("所在地: {}", ctrl.address),
                format!("商業登記番号 / 法人番号: {reg_id}"),
                format!("法務・プライバシー連絡先: {} <{}>", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::Ar => vec![LegalDocumentSection {
            id: "provider_identification".into(),
            heading: "1. بيانات مزود الخدمة (DDG §5 / FADP)".into(),
            paragraphs: vec![
                format!("المشغّل: {}", ctrl.name),
                format!("العنوان: {}", ctrl.address),
                format!("السجل التجاري / الرقم الضريبي: {reg_id}"),
                format!("جهة الاتصال القانونية والخصوصية: {} <{}>", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
    }
}

fn accessibility_sections(
    locale: Locale,
    ctrl: &DataControllerInfo,
) -> Vec<LegalDocumentSection> {
    match locale {
        Locale::En => vec![LegalDocumentSection {
            id: "wcag_conformance".into(),
            heading: "1. WCAG 2.2 AA/AAA & EAA (EN 301 549) Conformance".into(),
            paragraphs: vec![
                "Distribuk targets WCAG 2.2 Level AA/AAA conformance, full keyboard navigation, screen-reader landmarks, RTL layout mirroring for Arabic (ar), and an in-app Accessibility Drawer supporting AAA contrast, text scaling, reduced motion, and dyslexia-friendly typography.".into(),
                format!("Report accessibility barriers to {} <{}>.", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::Es => vec![LegalDocumentSection {
            id: "wcag_conformance".into(),
            heading: "1. Conformidad WCAG 2.2 AA/AAA y EAA (EN 301 549)".into(),
            paragraphs: vec![
                "Distribuk apunta al nivel WCAG 2.2 AA/AAA, navegación completa por teclado, puntos de referencia para lectores de pantalla, diseño RTL para árabe (ar) y un panel de accesibilidad con alto contraste AAA, tamaño de texto, movimiento reducido y tipografía legible.".into(),
                format!("Comunica barreras de accesibilidad a {} <{}>.", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::Fr => vec![LegalDocumentSection {
            id: "wcag_conformance".into(),
            heading: "1. Conformité WCAG 2.2 AA/AAA et EAA (EN 301 549)".into(),
            paragraphs: vec![
                "Distribuk vise la conformité WCAG 2.2 AA/AAA, une navigation complète au clavier, des repères ARIA pour lecteurs d'écran, la mise en page RTL pour l'arabe (ar) et un tiroir d'accessibilité (contraste AAA, taille du texte, réduction des animations, espacement dyslexie).".into(),
                format!("Signalez tout obstacle d'accessibilité à {} <{}>.", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::De => vec![LegalDocumentSection {
            id: "wcag_conformance".into(),
            heading: "1. Konformität mit WCAG 2.2 AA/AAA & BFSG / EAA (EN 301 549)".into(),
            paragraphs: vec![
                "Distribuk strebt Konformität nach WCAG 2.2 AA/AAA an, inklusive vollständiger Tastaturbedienbarkeit, Screenreader-Landmarks, RTL-Unterstützung für Arabisch (ar) und einem Barrierefreiheits-Menü für AAA-Kontrast, Schriftgröße, reduzierte Bewegung und lesefreundliche Typografie.".into(),
                format!("Melden Sie Barrieren bitte an {} <{}>.", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::Ja => vec![LegalDocumentSection {
            id: "wcag_conformance".into(),
            heading: "1. WCAG 2.2 AA/AAA および EAA（EN 301 549）準拠".into(),
            paragraphs: vec![
                "Distribuk は WCAG 2.2 レベル AA/AAA 準拠、完全なキーボード操作、スクリーンリーダー対応ランドマーク、アラビア語（ar）向け RTL レイアウト、AAA コントラスト・文字拡大・モーション低減・読みやすい書体を備えたアクセシビリティパネルを提供します。".into(),
                format!("アクセシビリティ上の障壁は {} <{}> までご報告ください。", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
        Locale::Ar => vec![LegalDocumentSection {
            id: "wcag_conformance".into(),
            heading: "1. التوافق مع WCAG 2.2 AA/AAA وقانون إمكانية الوصول الأوروبي (EN 301 549)".into(),
            paragraphs: vec![
                "يستهدف Distribuk التوافق مع معايير WCAG 2.2 AA/AAA، بما في ذلك التنقل الكامل بلوحة المفاتيح، ودعم قارئات الشاشة، والتخطيط من اليمين إلى اليسار (RTL) للغة العربية، ودرج إمكانية الوصول للتباين العالي AAA وتكبير النص وتقليل الحركة.".into(),
                format!("للإبلاغ عن أي عوائق في إمكانية الوصول يرجى التواصل مع {} <{}>.", ctrl.dpo_name, ctrl.dpo_email),
            ],
        }],
    }
}

fn subprocessors_sections(
    locale: Locale,
    ctrl: &DataControllerInfo,
    blob_backend_name: &str,
    email_provider_name: &str,
) -> Vec<LegalDocumentSection> {
    let region = &ctrl.data_residency_region;
    match locale {
        Locale::En => vec![LegalDocumentSection {
            id: "active_infrastructure".into(),
            heading: "1. Active Runtime Infrastructure & Subprocessors".into(),
            paragraphs: vec![
                format!("Blob storage backend: {blob_backend_name} (zero-trust client-side ML-KEM-1024+X25519+AES-256-GCM encrypted blobs only)."),
                format!("Transactional email provider: {email_provider_name}."),
                "Identity provider: Google OAuth2 / OIDC (Authorization Code + PKCE S256).".into(),
                format!("Data residency region: {region}. Database engine: None (plain PQ-encrypted files). Third-party trackers: None."),
            ],
        }],
        Locale::Es => vec![LegalDocumentSection {
            id: "active_infrastructure".into(),
            heading: "1. Infraestructura Activa y Subencargados".into(),
            paragraphs: vec![
                format!("Almacenamiento de blobs: {blob_backend_name} (únicamente archivos cifrados con ML-KEM-1024+X25519+AES-256-GCM)."),
                format!("Proveedor de correo transaccional: {email_provider_name}."),
                "Proveedor de identidad: Google OAuth2 / OIDC (Código de autorización + PKCE S256).".into(),
                format!("Región de residencia: {region}. Motor de base de datos: Ninguno (archivos planos cifrados). Rastreadores de terceros: Ninguno."),
            ],
        }],
        Locale::Fr => vec![LegalDocumentSection {
            id: "active_infrastructure".into(),
            heading: "1. Infrastructure Active et Sous-Traitants".into(),
            paragraphs: vec![
                format!("Stockage des fichiers : {blob_backend_name} (uniquement des blocs chiffrés ML-KEM-1024+X25519+AES-256-GCM)."),
                format!("Fournisseur d'e-mails transactionnels : {email_provider_name}."),
                "Fournisseur d'identité : Google OAuth2 / OIDC (Code d'autorisation + PKCE S256).".into(),
                format!("Région de résidence : {region}. Base de données : Aucune (fichiers chiffrés uniquement). Traceurs tiers : Aucun."),
            ],
        }],
        Locale::De => vec![LegalDocumentSection {
            id: "active_infrastructure".into(),
            heading: "1. Aktive Laufzeit-Infrastruktur & Auftragsverarbeiter".into(),
            paragraphs: vec![
                format!("Blob-Speicher-Backend: {blob_backend_name} (ausschließlich clientseitig mit ML-KEM-1024+X25519+AES-256-GCM verschlüsselte Blobs)."),
                format!("Transaktions-E-Mail-Anbieter: {email_provider_name}."),
                "Identitätsanbieter: Google OAuth2 / OIDC (Authorization Code + PKCE S256).".into(),
                format!("Datenresidenz-Region: {region}. Datenbank-Engine: Keine (nur verschlüsselte Dateien). Drittanbieter-Tracker: Keine."),
            ],
        }],
        Locale::Ja => vec![LegalDocumentSection {
            id: "active_infrastructure".into(),
            heading: "1. 稼働中インフラおよび復委託先".into(),
            paragraphs: vec![
                format!("Blob ストレージバックエンド: {blob_backend_name}（ML-KEM-1024+X25519+AES-256-GCM で暗号化されたデータのみ保存）。"),
                format!("トランザクションメール配信プロバイダー: {email_provider_name}。"),
                "ID プロバイダー: Google OAuth2 / OIDC（認可コード + PKCE S256）。".into(),
                format!("データ保管地域: {region}。データベースエンジン: なし（暗号化ファイルのみ）。第三者トラッカー: なし。"),
            ],
        }],
        Locale::Ar => vec![LegalDocumentSection {
            id: "active_infrastructure".into(),
            heading: "1. البنية التحتية النشطة والمعالجون الفرعيون".into(),
            paragraphs: vec![
                format!("خلفية تخزين الملفات: {blob_backend_name} (تخزين كتل مشفرة فقط عبر ML-KEM-1024+X25519+AES-256-GCM)."),
                format!("مزود البريد الإلكتروني للمعاملات: {email_provider_name}."),
                "مزود الهوية: Google OAuth2 / OIDC (رمز التفويض + PKCE S256).".into(),
                format!("منطقة إقامة البيانات: {region}. محرك قاعدة البيانات: لا يوجد (ملفات مشفرة فقط). أدوات التتبع الخارجية: لا يوجد."),
            ],
        }],
    }
}
