use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use distribuk_application::{AppResult, ApplicationError, BlobStoragePort, ClockPort};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Configuration for `S3BlobStorage` (works with AWS S3, MinIO, Cloudflare R2, LocalStack, etc.).
#[derive(Clone)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    pub endpoint_url: Option<String>,
    pub prefix: Option<String>,
    pub force_path_style: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint_url", &self.endpoint_url)
            .field("prefix", &self.prefix)
            .field("force_path_style", &self.force_path_style)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Lightweight S3-compatible `BlobStoragePort` adapter using AWS Signature Version 4
/// (`AWS4-HMAC-SHA256`) over `reqwest`. Stores exclusively pre-encrypted `PqEnvelopeV1` blobs.
pub struct S3BlobStorage {
    config: S3Config,
    client: Client,
    clock: Arc<dyn ClockPort>,
}

impl S3BlobStorage {
    pub fn new(config: S3Config, clock: Arc<dyn ClockPort>) -> AppResult<Self> {
        if config.bucket.trim().is_empty() {
            return Err(ApplicationError::Storage(
                "S3 bucket name must not be empty".into(),
            ));
        }
        if config.region.trim().is_empty() {
            return Err(ApplicationError::Storage(
                "S3 region must not be empty".into(),
            ));
        }
        if config.access_key_id.trim().is_empty() || config.secret_access_key.trim().is_empty() {
            return Err(ApplicationError::Storage(
                "S3 access_key_id and secret_access_key must be configured".into(),
            ));
        }

        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ApplicationError::Storage(format!("init S3 HTTP client: {e}")))?;
        Ok(Self {
            config,
            client,
            clock,
        })
    }

    fn full_object_key(&self, key: &str) -> AppResult<String> {
        if key.is_empty() || key.contains("..") || key.starts_with('/') || key.contains('\\') {
            return Err(ApplicationError::Storage("invalid S3 object key".into()));
        }
        let prefix = self
            .config
            .prefix
            .as_deref()
            .unwrap_or("")
            .trim_matches('/');
        if prefix.is_empty() {
            Ok(key.to_owned())
        } else {
            Ok(format!("{prefix}/{key}"))
        }
    }

    /// Returns `(request_url, host_header_value, canonical_uri)`.
    fn build_endpoint(&self, object_key: &str) -> AppResult<(String, String, String)> {
        let encoded_key = encode_s3_path(object_key);
        let bucket = &self.config.bucket;

        if let Some(ref custom) = self.config.endpoint_url
            && !custom.trim().is_empty()
        {
            let trimmed = custom.trim().trim_end_matches('/');
            let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
                ApplicationError::Storage("S3 endpoint_url must include scheme (http:// or https://)".into())
            })?;
            let (authority, base_path) = match rest.split_once('/') {
                Some((a, p)) => (a, format!("/{}", p.trim_matches('/'))),
                None => (rest, String::new()),
            };

            if self.config.force_path_style {
                let canonical_uri = format!("{base_path}/{bucket}/{encoded_key}");
                let url = format!("{scheme}://{authority}{canonical_uri}");
                return Ok((url, authority.to_owned(), canonical_uri));
            } else {
                let vhost = format!("{bucket}.{authority}");
                let canonical_uri = format!("{base_path}/{encoded_key}");
                let url = format!("{scheme}://{vhost}{canonical_uri}");
                return Ok((url, vhost, canonical_uri));
            }
        }

        if self.config.force_path_style {
            let host = format!("s3.{}.amazonaws.com", self.config.region);
            let canonical_uri = format!("/{bucket}/{encoded_key}");
            let url = format!("https://{host}{canonical_uri}");
            Ok((url, host, canonical_uri))
        } else {
            let host = format!("{bucket}.s3.{}.amazonaws.com", self.config.region);
            let canonical_uri = format!("/{encoded_key}");
            let url = format!("https://{host}{canonical_uri}");
            Ok((url, host, canonical_uri))
        }
    }

    fn sign_request(
        &self,
        method: &Method,
        host: &str,
        canonical_uri: &str,
        payload: &[u8],
        now: DateTime<Utc>,
    ) -> AppResult<HeaderMap> {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = sha256_hex(payload);

        let mut canonical_headers_list: Vec<(&str, String)> = vec![
            ("host", host.to_owned()),
            ("x-amz-content-sha256", payload_hash.clone()),
            ("x-amz-date", amz_date.clone()),
        ];
        if let Some(ref token) = self.config.session_token
            && !token.is_empty()
        {
            canonical_headers_list.push(("x-amz-security-token", token.clone()));
        }
        canonical_headers_list.sort_by(|a, b| a.0.cmp(b.0));

        let mut canonical_headers = String::new();
        let mut signed_headers_parts = Vec::with_capacity(canonical_headers_list.len());
        for (k, v) in &canonical_headers_list {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v.trim());
            canonical_headers.push('\n');
            signed_headers_parts.push(*k);
        }
        let signed_headers = signed_headers_parts.join(";");

        let canonical_request = format!(
            "{}\n{}\n\n{}\n{}\n{}",
            method.as_str(),
            canonical_uri,
            canonical_headers,
            signed_headers,
            payload_hash
        );

        let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, self.config.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date,
            credential_scope,
            sha256_hex(canonical_request.as_bytes())
        );

        let signing_key = derive_signing_key(
            &self.config.secret_access_key,
            &date_stamp,
            &self.config.region,
            "s3",
        )?;
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

        let auth_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.config.access_key_id, credential_scope, signed_headers, signature
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(host)
                .map_err(|e| ApplicationError::Storage(format!("invalid host header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(&payload_hash).map_err(|e| {
                ApplicationError::Storage(format!("invalid x-amz-content-sha256 header: {e}"))
            })?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&amz_date).map_err(|e| {
                ApplicationError::Storage(format!("invalid x-amz-date header: {e}"))
            })?,
        );
        if let Some(ref token) = self.config.session_token
            && !token.is_empty()
        {
            headers.insert(
                HeaderName::from_static("x-amz-security-token"),
                HeaderValue::from_str(token).map_err(|e| {
                    ApplicationError::Storage(format!("invalid session token header: {e}"))
                })?,
            );
        }
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&auth_header)
                .map_err(|e| ApplicationError::Storage(format!("invalid auth header: {e}")))?,
        );
        Ok(headers)
    }
}

#[async_trait]
impl BlobStoragePort for S3BlobStorage {
    async fn put_blob(&self, key: &str, encrypted_bytes: Vec<u8>) -> AppResult<()> {
        let obj_key = self.full_object_key(key)?;
        let (url, host, canonical_uri) = self.build_endpoint(&obj_key)?;
        let mut headers = self.sign_request(
            &Method::PUT,
            &host,
            &canonical_uri,
            &encrypted_bytes,
            self.clock.now(),
        )?;
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );

        let resp = self
            .client
            .put(&url)
            .headers(headers)
            .body(encrypted_bytes)
            .send()
            .await
            .map_err(|e| ApplicationError::Storage(format!("S3 PUT failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ApplicationError::Storage(format!(
                "S3 PUT returned {status}: {body}"
            )));
        }
        Ok(())
    }

    async fn get_blob(&self, key: &str) -> AppResult<Vec<u8>> {
        let obj_key = self.full_object_key(key)?;
        let (url, host, canonical_uri) = self.build_endpoint(&obj_key)?;
        let headers = self.sign_request(
            &Method::GET,
            &host,
            &canonical_uri,
            &[],
            self.clock.now(),
        )?;

        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| ApplicationError::Storage(format!("S3 GET failed: {e}")))?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Err(ApplicationError::NotFound(format!("s3 blob {key}")));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ApplicationError::Storage(format!(
                "S3 GET returned {status}: {body}"
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ApplicationError::Storage(format!("S3 GET read body failed: {e}")))?;
        Ok(bytes.to_vec())
    }

    async fn delete_blob(&self, key: &str) -> AppResult<()> {
        let obj_key = self.full_object_key(key)?;
        let (url, host, canonical_uri) = self.build_endpoint(&obj_key)?;
        let headers = self.sign_request(
            &Method::DELETE,
            &host,
            &canonical_uri,
            &[],
            self.clock.now(),
        )?;

        let resp = self
            .client
            .delete(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| ApplicationError::Storage(format!("S3 DELETE failed: {e}")))?;

        if resp.status() == StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Err(ApplicationError::Storage(format!(
            "S3 DELETE returned {status}: {body}"
        )))
    }

    async fn exists_blob(&self, key: &str) -> AppResult<bool> {
        let obj_key = self.full_object_key(key)?;
        let (url, host, canonical_uri) = self.build_endpoint(&obj_key)?;
        let headers = self.sign_request(
            &Method::HEAD,
            &host,
            &canonical_uri,
            &[],
            self.clock.now(),
        )?;

        let resp = self
            .client
            .head(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| ApplicationError::Storage(format!("S3 HEAD failed: {e}")))?;

        match resp.status() {
            s if s.is_success() => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            status => Err(ApplicationError::Storage(format!(
                "S3 HEAD returned unexpected status {status}"
            ))),
        }
    }

    fn backend_name(&self) -> &'static str {
        "s3"
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> AppResult<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| ApplicationError::Crypto(format!("hmac init: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn derive_signing_key(
    secret: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> AppResult<Vec<u8>> {
    let k_secret = format!("AWS4{secret}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    hmac_sha256(&k_service, b"aws4_request")
}

/// RFC 3986 URI path encoding for S3 object keys (preserves `/`).
fn encode_s3_path(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for byte in key.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
