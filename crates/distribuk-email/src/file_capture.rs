use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use distribuk_application::{
    AppResult, ApplicationError, ClockPort, CryptoPort, EmailCaptureReadPort, EmailPort,
    IdGeneratorPort,
};
use distribuk_domain::{CapturedEmailRecord, EmailMessage};

static EMAIL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Plain-file PQ-encrypted email capture adapter for local development & Playwright E2E tests.
///
/// Encrypts every captured email via `CryptoPort` (AAD `distribuk:v1:mail_capture:{id}`) and
/// writes atomically to `{data_dir}/mail_capture/{ts_ms}_{id}.email.enc`.
pub struct FileCaptureEmailAdapter {
    capture_dir: PathBuf,
    from_address: String,
    crypto: Arc<dyn CryptoPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
}

impl FileCaptureEmailAdapter {
    pub fn new(
        data_dir: impl Into<PathBuf>,
        from_address: String,
        crypto: Arc<dyn CryptoPort>,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdGeneratorPort>,
    ) -> AppResult<Self> {
        let capture_dir = data_dir.into().join("mail_capture");
        fs::create_dir_all(&capture_dir).map_err(|e| {
            ApplicationError::Email(format!(
                "create mail_capture dir {}: {e}",
                capture_dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&capture_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            capture_dir,
            from_address,
            crypto,
            clock,
            ids,
        })
    }

    fn aad(id: &str) -> Vec<u8> {
        format!("distribuk:v1:mail_capture:{id}").into_bytes()
    }

    fn atomic_write(path: &Path, bytes: &[u8]) -> AppResult<()> {
        let parent = path.parent().ok_or_else(|| {
            ApplicationError::Email(format!("missing parent for {}", path.display()))
        })?;
        fs::create_dir_all(parent)
            .map_err(|e| ApplicationError::Email(format!("create_dir_all: {e}")))?;

        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("email.enc");
        let seq = EMAIL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));

        let write_res = (|| -> std::io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, path)?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(ApplicationError::Email(format!(
                "write captured email {}: {err}",
                path.display()
            )));
        }

        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

#[async_trait]
impl EmailPort for FileCaptureEmailAdapter {
    async fn send(&self, message: EmailMessage) -> AppResult<()> {
        let id = self.ids.new_uuid();
        let captured_at = self.clock.now();
        let ts_ms = captured_at.timestamp_millis();

        let record = CapturedEmailRecord {
            id,
            captured_at,
            from: self.from_address.clone(),
            to: message.to,
            subject: message.subject,
            text_body: message.text_body,
            html_body: message.html_body,
            category: message.category,
        };

        let path = self.capture_dir.join(format!("{ts_ms:016}_{id}.email.enc"));
        let aad = Self::aad(&id.to_string());
        let crypto = Arc::clone(&self.crypto);

        tokio::task::spawn_blocking(move || {
            let json = serde_json::to_vec(&record)
                .map_err(|e| ApplicationError::Email(format!("serialize captured email: {e}")))?;
            let encrypted = crypto.encrypt_envelope(&json, &aad)?;
            Self::atomic_write(&path, &encrypted)
        })
        .await
        .map_err(|e| ApplicationError::Internal(format!("blocking email capture task: {e}")))?
    }

    fn provider_name(&self) -> &'static str {
        "file_capture"
    }
}

#[async_trait]
impl EmailCaptureReadPort for FileCaptureEmailAdapter {
    async fn list_captured_emails(&self) -> AppResult<Vec<CapturedEmailRecord>> {
        let dir = self.capture_dir.clone();
        let crypto = Arc::clone(&self.crypto);

        tokio::task::spawn_blocking(move || {
            let mut records = Vec::new();
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(records),
                Err(e) => {
                    return Err(ApplicationError::Email(format!(
                        "read mail_capture dir: {e}"
                    )));
                }
            };

            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let Some(stem) = name.strip_suffix(".email.enc") else {
                    continue;
                };
                let Some((_, id_str)) = stem.split_once('_') else {
                    continue;
                };
                let enc = fs::read(&path).map_err(|e| {
                    ApplicationError::Email(format!("read {}: {e}", path.display()))
                })?;
                let pt = crypto.decrypt_envelope(&enc, &Self::aad(id_str))?;
                let record: CapturedEmailRecord = serde_json::from_slice(&pt).map_err(|e| {
                    ApplicationError::Email(format!("deserialize {}: {e}", path.display()))
                })?;
                records.push(record);
            }

            records.sort_by_key(|r| std::cmp::Reverse(r.captured_at));
            Ok(records)
        })
        .await
        .map_err(|e| ApplicationError::Internal(format!("blocking list emails task: {e}")))?
    }

    async fn clear_captured_emails(&self) -> AppResult<()> {
        let dir = self.capture_dir.clone();
        tokio::task::spawn_blocking(move || {
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    return Err(ApplicationError::Email(format!(
                        "read mail_capture dir: {e}"
                    )));
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".email.enc"))
                {
                    let _ = fs::remove_file(path);
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| ApplicationError::Internal(format!("blocking clear emails task: {e}")))?
    }
}
