//! Axum HTTP inbound adapter for Distribuk.
//!
//! Strictly depends only on `distribuk-domain` and `distribuk-application` (inbound use-case
//! traits and `EmailCaptureReadPort`). Implements REST API endpoints, security headers,
//! CSRF protection, sharded sliding-window rate limiting, and static frontend serving.

pub mod dto;
pub mod error;
pub mod extractors;
pub mod handlers;
pub mod middleware;
pub mod rate_limit;
pub mod router;
pub mod state;

pub use rate_limit::{RateLimitConfig, ShardedRateLimiter};
pub use router::build_router;
pub use state::{AppState, WebConfig};

#[cfg(test)]
mod tests;
