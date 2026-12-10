use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use distribuk_application::{
    AppResult, ApplicationError, ArchivedSegmentHead, AuditArchiveStoragePort,
    AuditSegmentPutOptions, BlobStoragePort, ClockPort, ConditionalPutOutcome,
};
use distribuk_domain::MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES;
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

/// Lightweight S3-compatible `BlobStoragePort` and `AuditArchiveStoragePort` adapter using
/// AWS Signature Version 4 (`AWS4-HMAC-SHA256`) over `reqwest`. Stores exclusively pre-encrypted
/// `PqEnvelopeV1` blobs and sealed audit segments.
pub struct S3BlobStorage {
    config: S3Config,
    client: Client,
    clock: Arc<dyn ClockPort>,
    tigris_consistent: bool,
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
            tigris_consistent: false,
        })
    }

    /// Enables or disables sending `X-Tigris-Consistent: true` on audit archive requests
    /// (strongly consistent cross-region reads/writes/lists on Tigris Object Storage).
    pub fn with_tigris_consistent(mut self, enabled: bool) -> Self {
        self.tigris_consistent = enabled;
        self
    }

    fn normalized_prefix(&self) -> &str {
        self.config
            .prefix
            .as_deref()
            .unwrap_or("")
            .trim_matches('/')
    }

    fn full_object_key(&self, key: &str) -> AppResult<String> {
        if key.is_empty() || key.contains("..") || key.starts_with('/') || key.contains('\\') {
            return Err(ApplicationError::Storage("invalid S3 object key".into()));
        }
        let prefix = self.normalized_prefix();
        if prefix.is_empty() {
            Ok(key.to_owned())
        } else {
            Ok(format!("{prefix}/{key}"))
        }
    }

    fn full_list_prefix(&self, relative_prefix: &str) -> AppResult<String> {
        if relative_prefix.contains("..")
            || relative_prefix.starts_with('/')
            || relative_prefix.contains('\\')
        {
            return Err(ApplicationError::Storage("invalid S3 list prefix".into()));
        }
        let prefix = self.normalized_prefix();
        if prefix.is_empty() {
            Ok(relative_prefix.to_owned())
        } else if relative_prefix.is_empty() {
            Ok(format!("{prefix}/"))
        } else {
            Ok(format!("{prefix}/{relative_prefix}"))
        }
    }

    /// Returns `(bucket_url, host_header_value, canonical_uri)` for bucket-level APIs (`ListObjectsV2`).
    fn build_bucket_endpoint(&self) -> AppResult<(String, String, String)> {
        let bucket = &self.config.bucket;

        if let Some(ref custom) = self.config.endpoint_url
            && !custom.trim().is_empty()
        {
            let trimmed = custom.trim().trim_end_matches('/');
            let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
                ApplicationError::Storage(
                    "S3 endpoint_url must include scheme (http:// or https://)".into(),
                )
            })?;
            let (authority, base_path) = match rest.split_once('/') {
                Some((a, p)) => (a, format!("/{}", p.trim_matches('/'))),
                None => (rest, String::new()),
            };

            if self.config.force_path_style {
                let canonical_uri = format!("{base_path}/{bucket}");
                let url = format!("{scheme}://{authority}{canonical_uri}");
                return Ok((url, authority.to_owned(), canonical_uri));
            } else {
                let vhost = format!("{bucket}.{authority}");
                let canonical_uri = if base_path.is_empty() {
                    "/".to_owned()
                } else {
                    format!("{base_path}/")
                };
                let url = format!("{scheme}://{vhost}{canonical_uri}");
                return Ok((url, vhost, canonical_uri));
            }
        }

        if self.config.force_path_style {
            let host = format!("s3.{}.amazonaws.com", self.config.region);
            let canonical_uri = format!("/{bucket}");
            let url = format!("https://{host}{canonical_uri}");
            Ok((url, host, canonical_uri))
        } else {
            let host = format!("{bucket}.s3.{}.amazonaws.com", self.config.region);
            let canonical_uri = "/".to_owned();
            let url = format!("https://{host}/");
            Ok((url, host, canonical_uri))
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

    #[allow(clippy::too_many_arguments)]
    fn sign_request(
        &self,
        method: &Method,
        host: &str,
        canonical_uri: &str,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        payload: &[u8],
        now: DateTime<Utc>,
    ) -> AppResult<(HeaderMap, String)> {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = sha256_hex(payload);

        let canonical_query = build_canonical_query_string(query_params);

        let mut canonical_headers_list: Vec<(String, String)> = vec![
            ("host".to_owned(), normalize_header_value(host)),
            ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
            ("x-amz-date".to_owned(), amz_date.clone()),
        ];
        if let Some(ref token) = self.config.session_token
            && !token.is_empty()
        {
            canonical_headers_list.push((
                "x-amz-security-token".to_owned(),
                normalize_header_value(token),
            ));
        }
        for (name, value) in extra_headers {
            let lower = name.trim().to_ascii_lowercase();
            if lower.is_empty() {
                return Err(ApplicationError::Storage(
                    "empty header name in S3 request".into(),
                ));
            }
            if canonical_headers_list.iter().any(|(k, _)| k == &lower) {
                return Err(ApplicationError::Storage(format!(
                    "duplicate S3 header in signing request: {lower}"
                )));
            }
            canonical_headers_list.push((lower, normalize_header_value(value)));
        }
        canonical_headers_list.sort_by(|a, b| a.0.cmp(&b.0));

        let mut canonical_headers = String::new();
        let mut signed_headers_parts = Vec::with_capacity(canonical_headers_list.len());
        for (k, v) in &canonical_headers_list {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v);
            canonical_headers.push('\n');
            signed_headers_parts.push(k.as_str());
        }
        let signed_headers = signed_headers_parts.join(";");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.as_str(),
            canonical_uri,
            canonical_query,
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
        for (name, value) in &canonical_headers_list {
            let header_name = if name == "host" {
                HOST
            } else {
                HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                    ApplicationError::Storage(format!("invalid S3 header name {name}: {e}"))
                })?
            };
            let header_val = HeaderValue::from_str(value).map_err(|e| {
                ApplicationError::Storage(format!("invalid S3 header value for {name}: {e}"))
            })?;
            headers.insert(header_name, header_val);
        }
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&auth_header)
                .map_err(|e| ApplicationError::Storage(format!("invalid auth header: {e}")))?,
        );
        Ok((headers, canonical_query))
    }
}

#[async_trait]
impl BlobStoragePort for S3BlobStorage {
    async fn put_blob(&self, key: &str, encrypted_bytes: Vec<u8>) -> AppResult<()> {
        let obj_key = self.full_object_key(key)?;
        let (url, host, canonical_uri) = self.build_endpoint(&obj_key)?;
        let (mut headers, _) = self.sign_request(
            &Method::PUT,
            &host,
            &canonical_uri,
            &[],
            &[],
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
        let (headers, _) = self.sign_request(
            &Method::GET,
            &host,
            &canonical_uri,
            &[],
            &[],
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
        let (headers, _) = self.sign_request(
            &Method::DELETE,
            &host,
            &canonical_uri,
            &[],
            &[],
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
        let (headers, _) = self.sign_request(
            &Method::HEAD,
            &host,
            &canonical_uri,
            &[],
            &[],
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

#[async_trait]
impl AuditArchiveStoragePort for S3BlobStorage {
    async fn put_segment_if_none_match(
        &self,
        key: &str,
        encrypted_bytes: Vec<u8>,
        options: &AuditSegmentPutOptions,
    ) -> AppResult<ConditionalPutOutcome> {
        let obj_key = self.full_object_key(key)?;
        let (url, host, canonical_uri) = self.build_endpoint(&obj_key)?;
        let now = self.clock.now();

        let mut owned_headers: Vec<(&'static str, String)> =
            vec![("if-none-match", "*".to_owned())];

        if self.tigris_consistent {
            owned_headers.push(("x-tigris-consistent", "true".to_owned()));
        }

        if let Some(mode) = options.object_lock_mode {
            let retain_until = options.retain_until.ok_or_else(|| {
                ApplicationError::Storage(
                    "S3 Object Lock mode configured without retain_until timestamp".into(),
                )
            })?;
            if retain_until <= now {
                return Err(ApplicationError::Storage(
                    "S3 Object Lock retain_until timestamp must be in the future".into(),
                ));
            }
            let content_md5 = STANDARD.encode(md5_rfc1321(&encrypted_bytes));
            owned_headers.push(("content-md5", content_md5));
            owned_headers.push(("x-amz-object-lock-mode", mode.as_header_value().to_owned()));
            owned_headers.push((
                "x-amz-object-lock-retain-until-date",
                retain_until.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            ));
        }

        let extra_refs: Vec<(&str, &str)> = owned_headers
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();

        let (mut headers, _) = self.sign_request(
            &Method::PUT,
            &host,
            &canonical_uri,
            &[],
            &extra_refs,
            &encrypted_bytes,
            now,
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
            .map_err(|e| ApplicationError::Storage(format!("S3 audit segment PUT failed: {e}")))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(ConditionalPutOutcome::Created);
        }
        if status == StatusCode::PRECONDITION_FAILED {
            return Ok(ConditionalPutOutcome::AlreadyExists);
        }
        let body = resp.text().await.unwrap_or_default();
        if status == StatusCode::CONFLICT && body.contains("ConditionalRequestConflict") {
            return Ok(ConditionalPutOutcome::AlreadyExists);
        }
        Err(ApplicationError::Storage(format!(
            "S3 audit segment PUT returned {status}: {body}"
        )))
    }

    async fn get_segment(&self, key: &str) -> AppResult<Vec<u8>> {
        let obj_key = self.full_object_key(key)?;
        let (url, host, canonical_uri) = self.build_endpoint(&obj_key)?;
        let extra: Vec<(&str, &str)> = if self.tigris_consistent {
            vec![("x-tigris-consistent", "true")]
        } else {
            vec![]
        };
        let (headers, _) = self.sign_request(
            &Method::GET,
            &host,
            &canonical_uri,
            &[],
            &extra,
            &[],
            self.clock.now(),
        )?;

        let mut resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| ApplicationError::Storage(format!("S3 audit segment GET failed: {e}")))?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Err(ApplicationError::NotFound(format!("s3 audit segment {key}")));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ApplicationError::Storage(format!(
                "S3 audit segment GET returned {status}: {body}"
            )));
        }
        if let Some(cl) = resp.content_length()
            && cl > MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES as u64
        {
            return Err(ApplicationError::IntegrityMismatch(format!(
                "S3 audit segment {key} Content-Length ({cl} bytes) exceeds maximum allowed ({MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES} bytes)"
            )));
        }

        let initial_cap = resp
            .content_length()
            .and_then(|cl| usize::try_from(cl).ok())
            .map(|cl| cl.min(MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES))
            .unwrap_or(0);
        let mut out = Vec::with_capacity(initial_cap);
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            ApplicationError::Storage(format!("S3 audit segment GET read body failed: {e}"))
        })? {
            if out.len().saturating_add(chunk.len()) > MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES {
                return Err(ApplicationError::IntegrityMismatch(format!(
                    "S3 audit segment {key} body exceeded maximum allowed ({MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES} bytes)"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    async fn head_segment(&self, key: &str) -> AppResult<ArchivedSegmentHead> {
        let obj_key = self.full_object_key(key)?;
        let (url, host, canonical_uri) = self.build_endpoint(&obj_key)?;
        let extra: Vec<(&str, &str)> = if self.tigris_consistent {
            vec![("x-tigris-consistent", "true")]
        } else {
            vec![]
        };
        let (headers, _) = self.sign_request(
            &Method::HEAD,
            &host,
            &canonical_uri,
            &[],
            &extra,
            &[],
            self.clock.now(),
        )?;

        let resp = self
            .client
            .head(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| {
                ApplicationError::Storage(format!("S3 audit segment HEAD failed: {e}"))
            })?;

        match resp.status() {
            s if s.is_success() => {
                let content_length = resp
                    .headers()
                    .get(reqwest::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok());
                let etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_owned());
                Ok(ArchivedSegmentHead {
                    exists: true,
                    content_length,
                    etag,
                })
            }
            StatusCode::NOT_FOUND => Ok(ArchivedSegmentHead {
                exists: false,
                content_length: None,
                etag: None,
            }),
            status => Err(ApplicationError::Storage(format!(
                "S3 audit segment HEAD returned unexpected status {status}"
            ))),
        }
    }

    async fn list_segments(&self, prefix: &str) -> AppResult<Vec<String>> {
        const MAX_LIST_PAGES: usize = 1_000;

        let full_prefix = self.full_list_prefix(prefix)?;
        let strip_prefix = {
            let p = self.normalized_prefix();
            if p.is_empty() {
                None
            } else {
                Some(format!("{p}/"))
            }
        };
        let (base_url, host, canonical_uri) = self.build_bucket_endpoint()?;
        let extra: Vec<(&str, &str)> = if self.tigris_consistent {
            vec![("x-tigris-consistent", "true")]
        } else {
            vec![]
        };

        let mut continuation_token: Option<String> = None;
        let mut results = Vec::new();

        for _ in 0..MAX_LIST_PAGES {
            let mut query_params: Vec<(&str, &str)> = vec![("list-type", "2")];
            if !full_prefix.is_empty() {
                query_params.push(("prefix", full_prefix.as_str()));
            }
            if let Some(ref token) = continuation_token {
                query_params.push(("continuation-token", token.as_str()));
            }

            let (headers, canonical_query) = self.sign_request(
                &Method::GET,
                &host,
                &canonical_uri,
                &query_params,
                &extra,
                &[],
                self.clock.now(),
            )?;

            let request_url = format!("{base_url}?{canonical_query}");
            let resp = self
                .client
                .get(&request_url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| {
                    ApplicationError::Storage(format!("S3 ListObjectsV2 failed: {e}"))
                })?;

            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(ApplicationError::Storage(format!(
                    "S3 ListObjectsV2 returned {status}: {body}"
                )));
            }

            let xml = resp.text().await.map_err(|e| {
                ApplicationError::Storage(format!("S3 ListObjectsV2 read body failed: {e}"))
            })?;
            let page = parse_list_objects_v2_xml(&xml)?;
            for key in page.keys {
                let relative = match &strip_prefix {
                    Some(sp) => key.strip_prefix(sp.as_str()).unwrap_or(&key).to_owned(),
                    None => key,
                };
                results.push(relative);
            }

            if !page.is_truncated {
                results.sort();
                return Ok(results);
            }
            let Some(next) = page.next_continuation_token else {
                return Err(ApplicationError::Storage(
                    "S3 ListObjectsV2 reported IsTruncated=true without NextContinuationToken"
                        .into(),
                ));
            };
            if continuation_token.as_deref() == Some(next.as_str()) {
                return Err(ApplicationError::Storage(
                    "S3 ListObjectsV2 returned duplicate NextContinuationToken".into(),
                ));
            }
            continuation_token = Some(next);
        }

        Err(ApplicationError::Storage(
            "S3 ListObjectsV2 exceeded maximum pagination depth (1000 pages)".into(),
        ))
    }

    fn archive_backend_name(&self) -> &'static str {
        if self.tigris_consistent {
            "s3-tigris"
        } else {
            "s3"
        }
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

/// Strict RFC 3986 percent-encoding for AWS SigV4 query keys & values (`/` is encoded as `%2F`).
fn encode_sigv4_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Builds AWS SigV4 canonical query string sorted by `(encoded_key, encoded_value)`.
fn build_canonical_query_string(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (encode_sigv4_component(k), encode_sigv4_component(v)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Normalizes an HTTP header value per AWS SigV4 rules (trim outer whitespace and collapse
/// internal runs of spaces/tabs to a single space).
fn normalize_header_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

struct ListObjectsV2Page {
    keys: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

/// Strict, zero-dependency XML extractor for S3 `ListObjectsV2` responses.
fn parse_list_objects_v2_xml(xml: &str) -> AppResult<ListObjectsV2Page> {
    if !xml.contains("<ListBucketResult") {
        return Err(ApplicationError::Storage(
            "unexpected S3 ListObjectsV2 response: missing <ListBucketResult>".into(),
        ));
    }

    let mut keys = Vec::new();
    let mut rest = xml;
    while let Some(start_idx) = rest.find("<Contents>") {
        let after_start = &rest[start_idx + "<Contents>".len()..];
        let Some(end_idx) = after_start.find("</Contents>") else {
            return Err(ApplicationError::Storage(
                "malformed S3 ListObjectsV2 XML: unclosed <Contents>".into(),
            ));
        };
        let block = &after_start[..end_idx];
        if let Some(raw_key) = extract_xml_tag(block, "Key") {
            keys.push(unescape_xml_entities(raw_key));
        }
        rest = &after_start[end_idx + "</Contents>".len()..];
    }

    let is_truncated = extract_xml_tag(xml, "IsTruncated")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let next_continuation_token = extract_xml_tag(xml, "NextContinuationToken")
        .map(unescape_xml_entities)
        .filter(|s| !s.is_empty());

    Ok(ListObjectsV2Page {
        keys,
        is_truncated,
        next_continuation_token,
    })
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(&xml[start..start + end])
}

fn unescape_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        let mut entity = String::new();
        let mut closed = false;
        while let Some(&peeked) = chars.peek() {
            if peeked == '&' {
                break;
            }
            let Some(next) = chars.next() else {
                break;
            };
            if next == ';' {
                closed = true;
                break;
            }
            entity.push(next);
            if entity.len() > 12 {
                break;
            }
        }
        if !closed {
            out.push('&');
            out.push_str(&entity);
            continue;
        }
        match entity.as_str() {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other if other.starts_with("#x") || other.starts_with("#X") => {
                if let Ok(code) = u32::from_str_radix(&other[2..], 16)
                    && let Some(c) = char::from_u32(code)
                {
                    out.push(c);
                } else {
                    out.push('&');
                    out.push_str(other);
                    out.push(';');
                }
            }
            other if other.starts_with('#') => {
                if let Ok(code) = other[1..].parse::<u32>()
                    && let Some(c) = char::from_u32(code)
                {
                    out.push(c);
                } else {
                    out.push('&');
                    out.push_str(other);
                    out.push(';');
                }
            }
            other => {
                out.push('&');
                out.push_str(other);
                out.push(';');
            }
        }
    }
    out
}

/// Pure-Rust RFC 1321 MD5 digest used strictly for the S3 HTTP `Content-MD5` transport/Object-Lock
/// integrity header (never for cryptographic security — SHA-256 and ML-DSA-65 protect integrity).
pub(crate) fn md5_rfc1321(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([
                chunk[off],
                chunk[off + 1],
                chunk[off + 2],
                chunk[off + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}
