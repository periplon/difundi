use std::sync::Arc;
use std::time::Duration;

use distribuk_application::{AuditUseCases, AuthUseCases, ShareUseCases};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Spawns the periodic background reaper task that:
/// 1. Purges expired sessions and OAuth2 pending states.
/// 2. Detects newly expired shares (`ExpiredByTime` / `ExpiredByInactivity`), appends
///    `ShareExpired` audit entries, dispatches `ShareExpiredAlert` emails, and atomically
///    marks `expiry_notified_at`.
/// 3. Seals expired local hot audit entries into PQ-encrypted S3/Tigris segments (when archival
///    is configured), writes signed checkpoints, and prunes archived local files.
pub fn spawn_reaper(
    auth: Arc<dyn AuthUseCases>,
    shares: Arc<dyn ShareUseCases>,
    audit: Arc<dyn AuditUseCases>,
    interval_secs: u64,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let period = Duration::from_secs(interval_secs.max(1));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip immediate tick at t=0 so startup finishes cleanly before first sweep
        ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        tracing::info!("background reaper shutting down cleanly");
                        break;
                    }
                }
                _ = ticker.tick() => {
                    run_reaper_cycle(auth.as_ref(), shares.as_ref(), audit.as_ref()).await;
                }
            }
        }
    })
}

async fn run_reaper_cycle(
    auth: &dyn AuthUseCases,
    shares: &dyn ShareUseCases,
    audit: &dyn AuditUseCases,
) {
    match auth.purge_expired_auth_artifacts().await {
        Ok((sessions, states)) if sessions > 0 || states > 0 => {
            tracing::info!(
                purged_sessions = sessions,
                purged_oauth_states = states,
                "reaper purged expired auth artifacts"
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(error = %err, "reaper failed to purge expired auth artifacts");
        }
    }

    match shares.reap_expired_shares().await {
        Ok(notified) if notified > 0 => {
            tracing::info!(notified_shares = notified, "reaper processed expired shares");
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(error = %err, "reaper failed to process expired shares");
        }
    }

    match shares.purge_expired_otp_artifacts().await {
        Ok((challenges, grants)) if challenges > 0 || grants > 0 => {
            tracing::info!(
                purged_otp_challenges = challenges,
                purged_otp_grants = grants,
                "reaper purged expired Email OTP artifacts"
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(error = %err, "reaper failed to purge expired Email OTP artifacts");
        }
    }

    match audit.archive_expired_local_entries().await {
        Ok(summary) if summary.segments_sealed > 0 || summary.entries_pruned_locally > 0 => {
            tracing::info!(
                segments_sealed = summary.segments_sealed,
                entries_archived = summary.entries_archived,
                entries_pruned_locally = summary.entries_pruned_locally,
                bytes_uploaded = summary.bytes_uploaded,
                last_archived_sequence = ?summary.last_archived_sequence,
                "reaper archived expired local audit entries to S3"
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(
                error = %err,
                "reaper failed to archive expired local audit entries"
            );
        }
    }
}
