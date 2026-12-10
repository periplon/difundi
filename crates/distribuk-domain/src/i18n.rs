use serde::{Deserialize, Serialize};

/// Writing direction for UI layout and HTML email rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextDirection {
    Ltr,
    Rtl,
}

impl TextDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }
}

/// Officially supported Distribuk UI, legal disclosure, and email locales.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    En,
    Es,
    Fr,
    De,
    Ja,
    Ar,
}

/// Serializable metadata describing a supported locale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleMetadata {
    pub code: String,
    pub bcp47: String,
    pub native_name: String,
    pub dir: TextDirection,
}

impl Locale {
    pub const ALL: [Self; 6] = [Self::En, Self::Es, Self::Fr, Self::De, Self::Ja, Self::Ar];

    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Es => "es",
            Self::Fr => "fr",
            Self::De => "de",
            Self::Ja => "ja",
            Self::Ar => "ar",
        }
    }

    pub const fn as_str(self) -> &'static str {
        self.code()
    }

    pub const fn bcp47(self) -> &'static str {
        match self {
            Self::En => "en-US",
            Self::Es => "es-ES",
            Self::Fr => "fr-FR",
            Self::De => "de-DE",
            Self::Ja => "ja-JP",
            Self::Ar => "ar",
        }
    }

    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Es => "Español",
            Self::Fr => "Français",
            Self::De => "Deutsch",
            Self::Ja => "日本語",
            Self::Ar => "العربية",
        }
    }

    /// Returns `TextDirection::Rtl` iff `self == Locale::Ar`, otherwise `TextDirection::Ltr`.
    pub const fn direction(self) -> TextDirection {
        match self {
            Self::Ar => TextDirection::Rtl,
            Self::En | Self::Es | Self::Fr | Self::De | Self::Ja => TextDirection::Ltr,
        }
    }

    pub const fn dir(self) -> TextDirection {
        self.direction()
    }

    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Ar)
    }

    pub fn metadata(self) -> LocaleMetadata {
        LocaleMetadata {
            code: self.code().to_owned(),
            bcp47: self.bcp47().to_owned(),
            native_name: self.native_name().to_owned(),
            dir: self.direction(),
        }
    }

    pub fn all_metadata() -> Vec<LocaleMetadata> {
        Self::ALL.iter().map(|l| l.metadata()).collect()
    }

    /// Parses a locale code or BCP-47 tag (e.g. `"es-MX"`, `"ar_SA"`, `"FR"`) by primary subtag.
    pub fn from_code(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let primary = trimmed
            .split(['-', '_'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Self::En),
            "es" => Some(Self::Es),
            "fr" => Some(Self::Fr),
            "de" => Some(Self::De),
            "ja" => Some(Self::Ja),
            "ar" => Some(Self::Ar),
            _ => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::from_code(raw)
    }

    /// Parses an RFC 9110 `Accept-Language` header (`es-MX,es;q=0.9,en;q=0.8`) using exact
    /// integer milli-weights (`0..=1000`), ignoring `q=0` and invalid quality values.
    pub fn parse_accept_language(header: &str) -> Option<Self> {
        let mut weighted: Vec<(u16, usize, Self)> = Vec::new();
        for (idx, part) in header.split(',').enumerate() {
            let mut segments = part.split(';');
            let tag = segments.next().map(str::trim).unwrap_or_default();
            if tag.is_empty() || tag == "*" {
                continue;
            }
            let mut q_milli: u16 = 1000;
            let mut valid = true;
            for param in segments {
                let param = param.trim();
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    match parse_q_milli(v.trim()) {
                        Some(q) => q_milli = q,
                        None => {
                            valid = false;
                            break;
                        }
                    }
                }
            }
            if !valid || q_milli == 0 {
                continue;
            }
            if let Some(locale) = Self::from_code(tag) {
                weighted.push((q_milli, idx, locale));
            }
        }
        weighted.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        weighted.first().map(|entry| entry.2)
    }

    pub fn from_accept_language(header: &str) -> Option<Self> {
        Self::parse_accept_language(header)
    }

    /// Deterministic 5-level locale negotiation:
    /// 1. Explicit `?lang=` query param
    /// 2. Authenticated `User.preferred_locale`
    /// 3. `distribuk_locale` cookie
    /// 4. `Accept-Language` header
    /// 5. Configured default locale
    pub fn negotiate(
        query_lang: Option<&str>,
        user_preferred: Option<Self>,
        cookie_lang: Option<&str>,
        accept_language: Option<&str>,
        configured_default: Self,
    ) -> Self {
        if let Some(q) = query_lang.and_then(Self::from_code) {
            return q;
        }
        if let Some(u) = user_preferred {
            return u;
        }
        if let Some(c) = cookie_lang.and_then(Self::from_code) {
            return c;
        }
        if let Some(al) = accept_language.and_then(Self::parse_accept_language) {
            return al;
        }
        configured_default
    }
}

/// Parses an RFC 9110 qvalue (`0`..=`1` with up to 3 decimal digits) into `0..=1000`.
fn parse_q_milli(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 {
        return None;
    }
    if let Some((int_part, frac_part)) = raw.split_once('.') {
        if frac_part.is_empty() || frac_part.len() > 3 || !frac_part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        match int_part {
            "1" => {
                if frac_part.bytes().all(|b| b == b'0') {
                    Some(1000)
                } else {
                    None
                }
            }
            "0" => {
                let mut val = 0u16;
                let mut mult = 100u16;
                for b in frac_part.bytes() {
                    val += ((b - b'0') as u16) * mult;
                    mult /= 10;
                }
                Some(val)
            }
            _ => None,
        }
    } else {
        match raw {
            "0" => Some(0),
            "1" => Some(1000),
            _ => None,
        }
    }
}
