//! Composition root library for `distribuk-server`.

pub mod bootstrap;
pub mod config;
pub mod reaper;

pub use bootstrap::{ComposedApp, compose_application};
pub use config::DistribukConfig;
pub use reaper::spawn_reaper;
