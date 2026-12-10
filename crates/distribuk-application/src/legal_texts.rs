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
        LegalDocumentKind::Terms => terms_sections(locale, &ret_desc),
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
        (LegalDocumentKind::Privacy, Locale::En) => "Privacy Notice",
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
                id: "security_and_residency".into(),
                heading: "2. Post-Quantum Encryption, Zero-Database Storage & Residency".into(),
                paragraphs: vec![
                    format!("Data residency region: {}. All files and metadata are encrypted at rest with hybrid ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) on plain files with zero database engines.", ctrl.data_residency_region),
                    format!("Configured share retention ceiling: {}. Tamper-evident audit logs are hash-chained with SHA-256 and signed with FIPS 204 ML-DSA-65.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "3. Data Subject Rights & Global Privacy Control".into(),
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
                id: "security_and_residency".into(),
                heading: "2. Cifrado Poscuántico, Almacenamiento sin Base de Datos y Residencia".into(),
                paragraphs: vec![
                    format!("Región de residencia de datos: {}. Todos los archivos y metadatos se cifran en reposo con ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) en archivos planos sin bases de datos.", ctrl.data_residency_region),
                    format!("Límite de retención configurado para enlaces: {}. Los registros de auditoría están encadenados con SHA-256 y firmados con FIPS 204 ML-DSA-65.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "3. Derechos del Interesado y Global Privacy Control".into(),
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
                id: "security_and_residency".into(),
                heading: "2. Chiffrement Post-Quantique, Stockage Sans Base de Données et Résidence".into(),
                paragraphs: vec![
                    format!("Région d'hébergement des données : {}. Tous les fichiers et métadonnées sont chiffrés au repos avec ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) sur des fichiers simples sans moteur de base de données.", ctrl.data_residency_region),
                    format!("Plafond de conservation configuré pour les partages : {}. Les journaux d'audit sont chaînés en SHA-256 et signés avec FIPS 204 ML-DSA-65.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "3. Droits des Personnes Concernées et Global Privacy Control".into(),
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
                id: "security_and_residency".into(),
                heading: "2. Post-Quanten-Verschlüsselung, Datenbankfreie Speicherung & Datenresidenz".into(),
                paragraphs: vec![
                    format!("Datenresidenz-Region: {}. Alle Dateien und Metadaten werden ruhend mit hybridem ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) in reinen Dateien ohne Datenbank-Engine verschlüsselt.", ctrl.data_residency_region),
                    format!("Konfigurierte maximale Aufbewahrungsdauer für Freigaben: {}. Manipulationssichere Audit-Protokolle sind per SHA-256 verkettet und mit FIPS 204 ML-DSA-65 signiert.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "3. Betroffenenrechte und Global Privacy Control".into(),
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
                id: "security_and_residency".into(),
                heading: "2. 耐量子暗号・データベースレス保存・データ保管地域".into(),
                paragraphs: vec![
                    format!("データ保管地域: {}。すべてのファイルとメタデータはデータベースを使用せず、ハイブリッド ML-KEM-1024 + X25519 + AES-256-GCM（PqEnvelopeV1）で暗号化されたファイルとして保存されます。", ctrl.data_residency_region),
                    format!("共有リンクの最大保持期間上限: {}。改ざん検知可能な監査ログは SHA-256 ハッシュチェーンおよび FIPS 204 ML-DSA-65 署名で保護されています。", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "3. データ主体の権利と Global Privacy Control（Sec-GPC）".into(),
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
                id: "security_and_residency".into(),
                heading: "2. التشفير ما بعد الكمي والتخزين دون قواعد بيانات ومكان الإقامة".into(),
                paragraphs: vec![
                    format!("منطقة إقامة البيانات: {}. يتم تشفير جميع الملفات والبيانات الوصفية أثناء التخزين باستخدام ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1) في ملفات مستقلة دون أي محرك قاعدة بيانات.", ctrl.data_residency_region),
                    format!("الحد الأقصى لفترة الاحتفاظ بالمشاركات: {}. سجلات التدقيق متسلسلة عبر SHA-256 وموقعة رقمياً بواسطة FIPS 204 ML-DSA-65.", ret_desc),
                ],
            },
            LegalDocumentSection {
                id: "data_subject_rights".into(),
                heading: "3. حقوق أصحاب البيانات وإشارة الخصوصية العالمية (Sec-GPC)".into(),
                paragraphs: vec![
                    format!("الأطر التنظيمية النشطة ({j}): {frameworks}. المهلة القانونية للرد على الطلبات: {dsar_days} يوماً. الحد الأدنى لسن الموافقة الرقمية: {consent_age} عاماً."),
                    "يمكنك ممارسة حقوق الوصول والنقل (GET /api/privacy/export) والتصحيح (PATCH /api/privacy/profile) والمحو الكامل (POST /api/privacy/erasure) مباشرة داخل التطبيق. يحترم Distribuk إشارة Sec-GPC: 1 عالمياً ولا يستخدم أي أدوات تتبع خارجية.".into(),
                ],
            },
        ],
    }
}

fn terms_sections(locale: Locale, ret_desc: &str) -> Vec<LegalDocumentSection> {
    match locale {
        Locale::En => vec![
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "1. Acceptable Use & Encrypted Asset Sharing".into(),
                paragraphs: vec![
                    "You are responsible for ensuring you hold lawful rights to upload and share digital assets through Distribuk. Unlawful content, malware, and copyright infringement are strictly prohibited.".into(),
                    format!("Active retention ceiling for created shares: {ret_desc}."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "2. Notice-and-Action Reporting (EU DSA Art. 16 / DMCA)".into(),
                paragraphs: vec![
                    "Anyone may report allegedly illegal or infringing shares via POST /api/compliance/abuse-reports. Receipt is acknowledged electronically when a reporter email is provided.".into(),
                ],
            },
        ],
        Locale::Es => vec![
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "1. Uso Aceptable e Intercambio Cifrado de Activos".into(),
                paragraphs: vec![
                    "Eres responsable de contar con derechos legítimos para subir y compartir archivos digitales mediante Distribuk. Se prohíbe estrictamente el contenido ilícito, malware y la infracción de derechos de autor.".into(),
                    format!("Límite de retención activo para enlaces creados: {ret_desc}."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "2. Notificación y Acción (Art. 16 DSA UE / DMCA)".into(),
                paragraphs: vec![
                    "Cualquier persona puede denunciar enlaces presuntamente ilícitos o infractores mediante POST /api/compliance/abuse-reports. Se envía acuse de recibo electrónico si se proporciona un correo.".into(),
                ],
            },
        ],
        Locale::Fr => vec![
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "1. Utilisation Acceptable et Partage Chiffré".into(),
                paragraphs: vec![
                    "Vous êtes responsable de disposer des droits légaux nécessaires pour téléverser et partager des fichiers via Distribuk. Les contenus illicites, logiciels malveillants et atteintes aux droits d'auteur sont strictement interdits.".into(),
                    format!("Plafond de conservation actif pour les partages créés : {ret_desc}."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "2. Signalement et Action (Art. 16 DSA UE / DMCA)".into(),
                paragraphs: vec![
                    "Toute personne peut signaler un partage présumé illicite via POST /api/compliance/abuse-reports. Un accusé de réception électronique est transmis lorsqu'une adresse e-mail est fournie.".into(),
                ],
            },
        ],
        Locale::De => vec![
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "1. Zulässige Nutzung und verschlüsselter Dateiaustausch".into(),
                paragraphs: vec![
                    "Sie sind dafür verantwortlich, über die erforderlichen Rechte zum Hochladen und Teilen digitaler Dateien über Distribuk zu verfügen. Rechtswidrige Inhalte, Schadsoftware und Urheberrechtsverletzungen sind streng untersagt.".into(),
                    format!("Aktive maximale Aufbewahrungsfrist für erstellte Freigaben: {ret_desc}."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "2. Melde- und Abhilfeverfahren (Art. 16 EU-DSA / DMCA)".into(),
                paragraphs: vec![
                    "Jede Person kann mutmaßlich rechtswidrige Freigaben über POST /api/compliance/abuse-reports melden. Bei Angabe einer E-Mail-Adresse erfolgt eine elektronische Eingangsbestätigung.".into(),
                ],
            },
        ],
        Locale::Ja => vec![
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "1. 利用ルールと暗号化アセット共有".into(),
                paragraphs: vec![
                    "利用者は Distribuk でアップロード・共有するファイルについて正当な権利を有していることを確認する責任があります。違法コンテンツ、マルウェア、著作権侵害は厳禁です。".into(),
                    format!("作成される共有リンクの保持期間上限: {ret_desc}。"),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "2. 通報および対応手続（EU DSA 第16条 / DMCA）".into(),
                paragraphs: vec![
                    "違法または権利侵害の疑いがある共有は POST /api/compliance/abuse-reports から誰でも通報できます。メールアドレスが指定された場合は電子的に受付確認を通知します。".into(),
                ],
            },
        ],
        Locale::Ar => vec![
            LegalDocumentSection {
                id: "acceptable_use".into(),
                heading: "1. الاستخدام المقبول ومشاركة الأصول المشفرة".into(),
                paragraphs: vec![
                    "أنت مسؤول عن امتلاك الحقوق القانونية لرفع ومشاركة الأصول الرقمية عبر Distribuk. يُحظر تماماً المحتوى غير القانوني والبرمجيات الخبيثة وانتهاك حقوق الملكية الفكرية.".into(),
                    format!("الحد الأقصى النشط للاحتفاظ بالمشاركات المنشأة: {ret_desc}."),
                ],
            },
            LegalDocumentSection {
                id: "notice_and_action".into(),
                heading: "2. الإبلاغ واتخاذ الإجراء (المادة 16 من DSA الأوروبي / DMCA)".into(),
                paragraphs: vec![
                    "يمكن لأي شخص الإبلاغ عن مشاركات يُشتبه في عدم قانونيتها عبر POST /api/compliance/abuse-reports، ويتم إرسال إشعار استلام إلكتروني عند تقديم البريد الإلكتروني.".into(),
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
