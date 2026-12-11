//! Pure domain policy for safe in-browser asset preview.
//!
//! Mirrors `formal/asset_preview.rs` 1:1 (verified with Verus `--no-cheating`):
//! - Active web content (`application/xhtml+xml`, `image/svg+xml`, JavaScript,
//!   CSS/XSLT, plugins, MHTML) is unconditionally blocked (`ActiveContentBlocked`).
//! - HTML (`text/html`, `text/htm`, `application/html`) is permitted ONLY under
//!   `PreviewKind::SandboxedHtml` with mandatory [`HtmlSandboxProfile::STRICT`] isolation
//!   (`<iframe sandbox="" srcdoc="...">` + zero-network inner CSP + View Source toggle).
//! - Unknown, empty, or opaque binary MIME types fail closed (`UnsupportedMimeType`).
//! - Per-kind byte ceilings prevent browser memory exhaustion.
//! - Dual magic-byte verification (`verify_magic_bytes`) detects MIME spoofing and HTML-prepended
//!   polyglots (such as `<html>...%PDF-1.4`) without breaking upload/download backward compatibility.

use serde::{Deserialize, Serialize};

/// Maximum byte size allowed for in-browser plain/structured text preview (2 MiB).
pub const PREVIEW_MAX_TEXT_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum byte size allowed for in-browser sandboxed HTML preview (2 MiB).
pub const PREVIEW_MAX_HTML_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum byte size allowed for in-browser raster image preview (20 MiB).
pub const PREVIEW_MAX_IMAGE_BYTES: u64 = 20 * 1024 * 1024;
/// Maximum byte size allowed for in-browser audio preview (25 MiB).
pub const PREVIEW_MAX_AUDIO_BYTES: u64 = 25 * 1024 * 1024;
/// Maximum byte size allowed for in-browser video preview (50 MiB).
pub const PREVIEW_MAX_VIDEO_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum byte size allowed for in-browser PDF preview (25 MiB).
pub const PREVIEW_MAX_PDF_BYTES: u64 = 25 * 1024 * 1024;

/// Exhaustive canonical MIME classification matching `formal/asset_preview.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MimeClass {
    /// Non-scriptable raster images: PNG, JPEG, GIF, WebP, AVIF, BMP, ICO.
    SafeRasterImage,
    /// Inert plain text: text/plain, text/markdown, text/csv, text/tab-separated-values.
    SafePlainText,
    /// Structured text rendered strictly as escaped UTF-8 text (never DOM/XSLT):
    /// JSON, YAML, XML, TOML.
    SafeStructuredText,
    /// `application/pdf` (strictly offset-0 `%PDF-` magic-byte verified).
    SafePdf,
    /// Safe browser audio formats (MP3, MP4/M4A, OGG, WAV, WebM, FLAC, AAC).
    SafeAudio,
    /// Safe browser video formats (MP4, WebM, OGG).
    SafeVideo,
    /// Sandboxed HTML (`text/html`, `text/htm`, `application/html`), permitted ONLY under strict
    /// opaque-origin `<iframe sandbox="" srcdoc="...">` isolation with zero-network inner CSP.
    SandboxedHtml,
    /// Active MHTML / email archives (`message/rfc822`, `multipart/related`) — ALWAYS blocked.
    ActiveMhtml,
    /// Active XHTML (`application/xhtml+xml`).
    ActiveXhtml,
    /// Active SVG (`image/svg+xml`, `image/svg`).
    ActiveSvg,
    /// Active JavaScript / ECMAScript / VBScript / HTA.
    ActiveJavaScript,
    /// Active legacy plugins (`application/x-shockwave-flash`, `application/java-archive`, Silverlight).
    ActivePlugin,
    /// Active stylesheets / XSL transforms (`text/css`, `text/xsl`, `application/xslt+xml`).
    ActiveStyleOrTransform,
    /// Empty or missing MIME type.
    EmptyOrMissing,
    /// Explicit opaque binary (`application/octet-stream`).
    OctetStream,
    /// Archives or known binary executables.
    ArchiveOrBinary,
    /// Any other unrecognized MIME type (always fails closed).
    Unknown,
}

impl MimeClass {
    /// Returns `true` iff this class represents active/scriptable web content that must NEVER
    /// be rendered as an in-browser preview.
    #[must_use]
    pub const fn is_active_content(self) -> bool {
        matches!(
            self,
            Self::ActiveMhtml
                | Self::ActiveXhtml
                | Self::ActiveSvg
                | Self::ActiveJavaScript
                | Self::ActivePlugin
                | Self::ActiveStyleOrTransform
        )
    }

    /// Returns `true` iff this class is empty, opaque binary, archive, or unrecognized.
    #[must_use]
    pub const fn is_unknown_or_binary(self) -> bool {
        matches!(
            self,
            Self::EmptyOrMissing | Self::OctetStream | Self::ArchiveOrBinary | Self::Unknown
        )
    }
}

/// Safe in-browser rendering mode selected by [`PreviewPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewKind {
    None,
    Text,
    Image,
    Audio,
    Video,
    Pdf,
    SandboxedHtml,
}

/// Mandatory browser sandbox isolation profile required for [`PreviewKind::SandboxedHtml`].
/// Mirrors `HtmlSandboxProfile` in `formal/asset_preview.rs` 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlSandboxProfile {
    pub opaque_origin: bool,
    pub allow_scripts: bool,
    pub allow_same_origin: bool,
    pub allow_forms: bool,
    pub allow_popups: bool,
    pub allow_top_navigation: bool,
    pub block_external_network: bool,
    pub allow_source_view_toggle: bool,
}

impl HtmlSandboxProfile {
    pub const STRICT: Self = Self {
        opaque_origin: true,
        allow_scripts: false,
        allow_same_origin: false,
        allow_forms: false,
        allow_popups: false,
        allow_top_navigation: false,
        block_external_network: true,
        allow_source_view_toggle: true,
    };
}

/// Deterministic denial reason when an asset cannot be previewed in the browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewBlockReason {
    ActiveContentBlocked,
    UnsupportedMimeType,
    TooLarge,
    EmptyAsset,
    AssetDeleted,
}

/// Server-computed preview eligibility descriptor included in owner & portal asset DTOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewCapability {
    pub supported: bool,
    pub kind: PreviewKind,
    pub max_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<PreviewBlockReason>,
}

/// Configurable per-kind preview byte ceilings and feature toggles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreviewLimits {
    pub max_image_bytes: u64,
    pub max_text_bytes: u64,
    pub max_pdf_bytes: u64,
    pub max_audio_bytes: u64,
    pub max_video_bytes: u64,
    pub max_html_bytes: u64,
    pub allow_pdf: bool,
    pub allow_sandboxed_html: bool,
}

impl Default for PreviewLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl PreviewLimits {
    pub const DEFAULT: Self = Self {
        max_image_bytes: PREVIEW_MAX_IMAGE_BYTES,
        max_text_bytes: PREVIEW_MAX_TEXT_BYTES,
        max_pdf_bytes: PREVIEW_MAX_PDF_BYTES,
        max_audio_bytes: PREVIEW_MAX_AUDIO_BYTES,
        max_video_bytes: PREVIEW_MAX_VIDEO_BYTES,
        max_html_bytes: PREVIEW_MAX_HTML_BYTES,
        allow_pdf: true,
        allow_sandboxed_html: true,
    };

    #[must_use]
    pub const fn max_bytes_for_kind(self, kind: PreviewKind) -> u64 {
        match kind {
            PreviewKind::None => 0,
            PreviewKind::Image => self.max_image_bytes,
            PreviewKind::Text => self.max_text_bytes,
            PreviewKind::Pdf => {
                if self.allow_pdf {
                    self.max_pdf_bytes
                } else {
                    0
                }
            }
            PreviewKind::Audio => self.max_audio_bytes,
            PreviewKind::Video => self.max_video_bytes,
            PreviewKind::SandboxedHtml => {
                if self.allow_sandboxed_html {
                    self.max_html_bytes
                } else {
                    0
                }
            }
        }
    }
}

/// Stateless domain policy evaluating MIME classification, preview eligibility, and magic bytes.
pub struct PreviewPolicy;

impl PreviewPolicy {
    /// Canonicalizes an arbitrary MIME string:
    /// - Rejects control characters (header injection defense)
    /// - Strips `; parameters` (e.g., `; charset=utf-8`)
    /// - Trims whitespace & lowercases ASCII
    /// - Requires `len <= 127`, exactly one `/`, non-empty type/subtype, and RFC 6838 token chars
    ///
    /// Returns `"application/octet-stream"` for any malformed or empty input.
    #[must_use]
    pub fn canonicalize_mime(raw: &str) -> String {
        if raw.chars().any(char::is_control) {
            return "application/octet-stream".to_owned();
        }
        let essence = raw.split(';').next().unwrap_or_default().trim();
        if essence.is_empty() || essence.len() > 127 {
            return "application/octet-stream".to_owned();
        }
        let Some((ty, sub)) = essence.split_once('/') else {
            return "application/octet-stream".to_owned();
        };
        if ty.is_empty() || sub.is_empty() || sub.contains('/') {
            return "application/octet-stream".to_owned();
        }
        let valid_token = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_'))
        };
        if valid_token(ty) && valid_token(sub) {
            essence.to_ascii_lowercase()
        } else {
            "application/octet-stream".to_owned()
        }
    }

    /// Maps a raw MIME string into an exhaustive [`MimeClass`].
    #[must_use]
    pub fn classify_mime_class(raw: &str) -> MimeClass {
        if raw.trim().is_empty() {
            return MimeClass::EmptyOrMissing;
        }
        let canonical = Self::canonicalize_mime(raw);
        match canonical.as_str() {
            // Sandboxed HTML (strictly isolated via opaque <iframe sandbox="" srcdoc="..."> + View Source)
            "text/html" | "text/htm" | "application/html" => MimeClass::SandboxedHtml,

            // Active / executable web content (ALWAYS blocked)
            "message/rfc822" | "multipart/related" => MimeClass::ActiveMhtml,
            "application/xhtml+xml" => MimeClass::ActiveXhtml,
            "image/svg+xml" | "image/svg" => MimeClass::ActiveSvg,
            "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/jscript"
            | "text/vbscript"
            | "application/hta" => MimeClass::ActiveJavaScript,
            "application/x-shockwave-flash"
            | "application/java-archive"
            | "application/x-silverlight-app" => MimeClass::ActivePlugin,
            "text/css" | "text/xsl" | "application/xslt+xml" => MimeClass::ActiveStyleOrTransform,

            // Safe raster images (strictly non-SVG)
            "image/png"
            | "image/jpeg"
            | "image/jpg"
            | "image/gif"
            | "image/webp"
            | "image/avif"
            | "image/bmp"
            | "image/x-icon"
            | "image/vnd.microsoft.icon" => MimeClass::SafeRasterImage,

            // Safe plain text
            "text/plain" | "text/markdown" | "text/x-markdown" | "text/csv"
            | "text/tab-separated-values" => MimeClass::SafePlainText,

            // Safe structured text (rendered ONLY as escaped UTF-8 textContent)
            "application/json"
            | "text/json"
            | "application/xml"
            | "text/xml"
            | "text/yaml"
            | "application/yaml"
            | "application/x-yaml"
            | "text/x-yaml"
            | "application/toml"
            | "text/toml" => MimeClass::SafeStructuredText,

            // PDF
            "application/pdf" => MimeClass::SafePdf,

            // Safe browser audio
            "audio/mpeg" | "audio/mp4" | "audio/ogg" | "audio/wav" | "audio/x-wav"
            | "audio/webm" | "audio/flac" | "audio/aac" => MimeClass::SafeAudio,

            // Safe browser video
            "video/mp4" | "video/webm" | "video/ogg" => MimeClass::SafeVideo,

            // Opaque binary / archives / unknown (always fail closed)
            "application/octet-stream" => MimeClass::OctetStream,
            "application/zip"
            | "application/x-zip-compressed"
            | "application/gzip"
            | "application/x-tar"
            | "application/x-7z-compressed"
            | "application/vnd.rar"
            | "application/x-executable"
            | "application/x-msdownload" => MimeClass::ArchiveOrBinary,
            _ => MimeClass::Unknown,
        }
    }

    /// Maps a [`MimeClass`] to its [`PreviewKind`] under the provided [`PreviewLimits`].
    #[must_use]
    pub const fn classify_kind(mime_class: MimeClass, limits: PreviewLimits) -> PreviewKind {
        match mime_class {
            MimeClass::SafeRasterImage => PreviewKind::Image,
            MimeClass::SafePlainText | MimeClass::SafeStructuredText => PreviewKind::Text,
            MimeClass::SafePdf => {
                if limits.allow_pdf {
                    PreviewKind::Pdf
                } else {
                    PreviewKind::None
                }
            }
            MimeClass::SafeAudio => PreviewKind::Audio,
            MimeClass::SafeVideo => PreviewKind::Video,
            MimeClass::SandboxedHtml => {
                if limits.allow_sandboxed_html {
                    PreviewKind::SandboxedHtml
                } else {
                    PreviewKind::None
                }
            }
            MimeClass::ActiveMhtml
            | MimeClass::ActiveXhtml
            | MimeClass::ActiveSvg
            | MimeClass::ActiveJavaScript
            | MimeClass::ActivePlugin
            | MimeClass::ActiveStyleOrTransform
            | MimeClass::EmptyOrMissing
            | MimeClass::OctetStream
            | MimeClass::ArchiveOrBinary
            | MimeClass::Unknown => PreviewKind::None,
        }
    }

    /// Returns the mandatory browser isolation profile for [`PreviewKind::SandboxedHtml`].
    #[must_use]
    pub const fn required_sandbox_profile(kind: PreviewKind) -> Option<HtmlSandboxProfile> {
        match kind {
            PreviewKind::SandboxedHtml => Some(HtmlSandboxProfile::STRICT),
            PreviewKind::None
            | PreviewKind::Text
            | PreviewKind::Image
            | PreviewKind::Audio
            | PreviewKind::Video
            | PreviewKind::Pdf => None,
        }
    }

    /// Evaluates preview capability for a `(content_type, size_bytes)` pair using [`PreviewLimits::DEFAULT`].
    #[must_use]
    pub fn evaluate(content_type: &str, size_bytes: u64) -> PreviewCapability {
        Self::evaluate_with_limits(content_type, size_bytes, PreviewLimits::DEFAULT)
    }

    /// Evaluates preview capability with explicit [`PreviewLimits`], mirroring `formal/asset_preview.rs`.
    #[must_use]
    pub fn evaluate_with_limits(
        content_type: &str,
        size_bytes: u64,
        limits: PreviewLimits,
    ) -> PreviewCapability {
        let mime_class = Self::classify_mime_class(content_type);
        if mime_class.is_active_content() {
            return PreviewCapability {
                supported: false,
                kind: PreviewKind::None,
                max_bytes: 0,
                reason: Some(PreviewBlockReason::ActiveContentBlocked),
            };
        }

        let kind = Self::classify_kind(mime_class, limits);
        if kind == PreviewKind::None {
            return PreviewCapability {
                supported: false,
                kind: PreviewKind::None,
                max_bytes: 0,
                reason: Some(PreviewBlockReason::UnsupportedMimeType),
            };
        }

        let max_bytes = limits.max_bytes_for_kind(kind);
        if size_bytes == 0 {
            return PreviewCapability {
                supported: false,
                kind: PreviewKind::None,
                max_bytes,
                reason: Some(PreviewBlockReason::EmptyAsset),
            };
        }
        if size_bytes > max_bytes {
            return PreviewCapability {
                supported: false,
                kind: PreviewKind::None,
                max_bytes,
                reason: Some(PreviewBlockReason::TooLarge),
            };
        }

        PreviewCapability {
            supported: true,
            kind,
            max_bytes,
            reason: None,
        }
    }

    /// Verifies that decrypted `bytes` match the expected magic-byte signature (or valid NUL-free
    /// UTF-8 for text types) for `content_type` AND fit within the preview size cap.
    ///
    /// Used strictly as a defense-in-depth preview gate (`X-Distribuk-Preview-Verified` header);
    /// never rejects raw uploads or attachment downloads.
    #[must_use]
    pub fn verify_magic_bytes(content_type: &str, bytes: &[u8]) -> bool {
        let size_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let cap = Self::evaluate(content_type, size_u64);
        if !cap.supported {
            return false;
        }
        let canonical = Self::canonicalize_mime(content_type);
        match canonical.as_str() {
            // Strict offset-0 PDF header (rejects `<html><script>...</script>%PDF-1.4` polyglots)
            "application/pdf" => {
                bytes.len() >= 8
                    && bytes.starts_with(b"%PDF-")
                    && matches!(bytes[5], b'1' | b'2')
                    && bytes[6] == b'.'
                    && bytes[7].is_ascii_digit()
            }

            // Raster images
            "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "image/jpeg" | "image/jpg" => {
                bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF
            }
            "image/gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
            "image/webp" => {
                bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
            }
            "image/avif" => Self::verify_iso_bmff_avif(bytes),
            "image/bmp" => {
                if bytes.len() < 14 || !bytes.starts_with(b"BM") {
                    return false;
                }
                let pixel_offset =
                    u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
                pixel_offset >= 14 && pixel_offset < bytes.len()
            }
            "image/x-icon" | "image/vnd.microsoft.icon" => {
                bytes.starts_with(&[0x00, 0x00, 0x01, 0x00])
                    || bytes.starts_with(&[0x00, 0x00, 0x02, 0x00])
            }

            // Audio
            "audio/mpeg" => {
                (bytes.len() >= 10 && bytes.starts_with(b"ID3"))
                    || (bytes.len() >= 4
                        && bytes[0] == 0xFF
                        && (bytes[1] & 0xE0) == 0xE0
                        && (bytes[1] & 0x18) != 0x08
                        && matches!(bytes[1] & 0x06, 0x02 | 0x04)
                        && (bytes[2] & 0xF0) != 0x00
                        && (bytes[2] & 0xF0) != 0xF0
                        && (bytes[2] & 0x0C) != 0x0C)
            }
            "audio/wav" | "audio/x-wav" => {
                bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE"
            }
            "audio/ogg" | "video/ogg" => bytes.starts_with(b"OggS"),
            "audio/flac" => bytes.starts_with(b"fLaC"),
            "audio/mp4" | "video/mp4" => Self::verify_iso_bmff_mp4(bytes),
            "audio/webm" | "video/webm" => bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]),
            "audio/aac" => {
                (bytes.len() >= 10 && bytes.starts_with(b"ID3"))
                    || (bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xF6) == 0xF0)
            }

            // Text, structured text & sandboxed HTML: must be valid UTF-8 with no NUL bytes
            _ if matches!(cap.kind, PreviewKind::Text | PreviewKind::SandboxedHtml) => {
                !bytes.contains(&0x00) && std::str::from_utf8(bytes).is_ok()
            }

            _ => false,
        }
    }

    /// Parses and validates an ISO BMFF `ftyp` box at offset 0, preventing `<!--ftyp` HTML/SVG
    /// polyglots and unaligned brand matches.
    fn parse_iso_bmff_ftyp(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
        if bytes.len() < 16 || &bytes[4..8] != b"ftyp" {
            return None;
        }
        let box_size = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if box_size < 16 || !box_size.is_multiple_of(4) || box_size > bytes.len() {
            return None;
        }
        let major_brand = &bytes[8..12];
        let compat_end = box_size.min(128);
        let compat_brands = &bytes[16..compat_end];
        Some((major_brand, compat_brands))
    }

    fn verify_iso_bmff_avif(bytes: &[u8]) -> bool {
        const AVIF_BRANDS: [&[u8; 4]; 3] = [b"avif", b"avis", b"mif1"];
        let Some((major, compat)) = Self::parse_iso_bmff_ftyp(bytes) else {
            return false;
        };
        let major_match = AVIF_BRANDS.iter().any(|b| b.as_slice() == major);
        major_match
            || compat
                .as_chunks::<4>()
                .0
                .iter()
                .any(|b| AVIF_BRANDS.contains(&b))
    }

    fn verify_iso_bmff_mp4(bytes: &[u8]) -> bool {
        const IMAGE_ONLY_MAJOR_BRANDS: [&[u8; 4]; 8] = [
            b"avif", b"avis", b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1",
        ];
        const MP4_MEDIA_BRANDS: [&[u8; 4]; 21] = [
            b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"M4A ",
            b"M4V ", b"M4B ", b"M4P ", b"qt  ", b"avc1", b"dash", b"msdh", b"msix", b"3gp4",
            b"3gp5", b"3gp6", b"3g2a",
        ];
        let Some((major, compat)) = Self::parse_iso_bmff_ftyp(bytes) else {
            return false;
        };
        if IMAGE_ONLY_MAJOR_BRANDS.iter().any(|b| b.as_slice() == major) {
            return false;
        }
        MP4_MEDIA_BRANDS.iter().any(|b| b.as_slice() == major)
            || compat
                .as_chunks::<4>()
                .0
                .iter()
                .any(|b| MP4_MEDIA_BRANDS.contains(&b))
    }
}
