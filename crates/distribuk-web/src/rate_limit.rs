use std::collections::{HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const SHARD_COUNT: usize = 16;
const MAX_ENTRIES_PER_SHARD: usize = 4_096;
const MAX_TTL_SECS: u64 = 60 * 60;

/// Configurable rate-limit thresholds (ARCHITECTURE.md §9.1 & §10.2).
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub api_per_minute: u32,
    pub auth_per_minute: u32,
    pub download_per_minute: u32,
    pub passphrase_failures_per_15m: u32,
    pub abuse_reports_per_15m: u32,
    pub otp_requests_per_ip_10m: u32,
    pub otp_verify_per_ip_10m: u32,
    pub otp_requests_per_share_hour: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            api_per_minute: 120,
            auth_per_minute: 30,
            download_per_minute: 30,
            passphrase_failures_per_15m: 10,
            abuse_reports_per_15m: 10,
            otp_requests_per_ip_10m: 10,
            otp_verify_per_ip_10m: 20,
            otp_requests_per_share_hour: 20,
        }
    }
}

/// Sharded in-memory sliding-window rate limiter.
pub struct ShardedRateLimiter {
    shards: Vec<Mutex<HashMap<String, VecDeque<Instant>>>>,
    config: RateLimitConfig,
}

impl ShardedRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(HashMap::new()));
        }
        Self { shards, config }
    }

    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    fn shard_for(&self, key: &str) -> &Mutex<HashMap<String, VecDeque<Instant>>> {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let idx = (hasher.finish() as usize) % SHARD_COUNT;
        &self.shards[idx]
    }

    fn evict_stale_if_needed(map: &mut HashMap<String, VecDeque<Instant>>, now: Instant) {
        if map.len() < MAX_ENTRIES_PER_SHARD {
            return;
        }
        let max_ttl = Duration::from_secs(MAX_TTL_SECS);
        map.retain(|_, queue| {
            while let Some(&front) = queue.front() {
                if now.duration_since(front) >= max_ttl {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            !queue.is_empty()
        });
        // If still at capacity under high-cardinality IP flood, evict oldest bucket(s).
        while map.len() >= MAX_ENTRIES_PER_SHARD {
            let oldest_key = map
                .iter()
                .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                map.remove(&k);
            } else {
                break;
            }
        }
    }

    /// Checks and records one event in a sliding window.
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if rate-limited.
    pub fn check_and_record(&self, key: &str, max_requests: u32, window_secs: u64) -> Result<(), u64> {
        if max_requests == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let window = Duration::from_secs(window_secs);
        let mut guard = self
            .shard_for(key)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(key) {
            Self::evict_stale_if_needed(&mut guard, now);
        }
        let queue = guard.entry(key.to_owned()).or_default();

        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= max_requests as usize {
            let oldest = queue.front().copied().unwrap_or(now);
            let remaining = window
                .checked_sub(now.duration_since(oldest))
                .unwrap_or(Duration::from_secs(1));
            return Err(remaining.as_secs().max(1));
        }

        queue.push_back(now);
        Ok(())
    }

    /// Checks whether `(ip, share_token)` is currently locked out from passphrase attempts.
    pub fn check_passphrase_lockout(&self, ip: &str, token: &str) -> Result<(), u64> {
        let limit = self.config.passphrase_failures_per_15m;
        if limit == 0 {
            return Ok(());
        }
        let key = format!("pwfail:{ip}:{token}");
        let now = Instant::now();
        let window = Duration::from_secs(15 * 60);
        let mut guard = self
            .shard_for(&key)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(queue) = guard.get_mut(&key) else {
            return Ok(());
        };
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= limit as usize {
            let oldest = queue.front().copied().unwrap_or(now);
            let remaining = window
                .checked_sub(now.duration_since(oldest))
                .unwrap_or(Duration::from_secs(1));
            return Err(remaining.as_secs().max(1));
        }
        Ok(())
    }

    /// Records a failed passphrase attempt for `(ip, share_token)` in the 15-minute sliding window.
    pub fn record_passphrase_failure(&self, ip: &str, token: &str) {
        let key = format!("pwfail:{ip}:{token}");
        let now = Instant::now();
        let window = Duration::from_secs(15 * 60);
        let mut guard = self
            .shard_for(&key)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&key) {
            Self::evict_stale_if_needed(&mut guard, now);
        }
        let queue = guard.entry(key).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
        queue.push_back(now);
    }

    /// Clears passphrase failure history after a successful verification.
    pub fn reset_passphrase_failures(&self, ip: &str, token: &str) {
        let key = format!("pwfail:{ip}:{token}");
        let mut guard = self
            .shard_for(&key)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(&key);
    }
}
