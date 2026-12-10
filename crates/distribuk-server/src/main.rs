use std::net::SocketAddr;

use distribuk_server::{DistribukConfig, compose_application, spawn_reaper};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    init_tracing();

    let config = match DistribukConfig::load() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "failed to load Distribuk configuration");
            std::process::exit(1);
        }
    };

    let composed = match compose_application(config).await {
        Ok(app) => app,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize Distribuk application");
            std::process::exit(1);
        }
    };

    let bind_addr = composed.config.server.bind_addr.clone();
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(bind_addr = %bind_addr, error = %err, "failed to bind HTTP listener");
            std::process::exit(1);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let reaper_handle = spawn_reaper(
        composed.auth,
        composed.shares,
        composed.audit,
        composed.config.server.reaper_interval_secs,
        shutdown_rx,
    );

    tracing::info!(
        bind_addr = %bind_addr,
        public_base_url = %composed.config.server.public_base_url,
        blob_backend = %composed.blob_backend,
        email_provider = %composed.email_provider,
        audit_archive_enabled = composed.audit_archive_enabled,
        audit_local_retention_secs = ?composed.audit_local_retention_secs,
        signing_key_id = %composed.signing_key_id,
        "Distribuk server listening (ML-KEM-1024+X25519 at rest, ML-DSA-65 audit signatures, ZERO database)"
    );

    let server_result = axum::serve(
        listener,
        composed
            .router
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    let _ = shutdown_tx.send(true);
    let _ = reaper_handle.await;

    if let Err(err) = server_result {
        tracing::error!(error = %err, "Distribuk HTTP server terminated with error");
        std::process::exit(1);
    }

    tracing::info!("Distribuk server shut down cleanly");
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,distribuk=debug"));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received, draining HTTP connections");
}
