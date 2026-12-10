//! Composition root library for `difundi-server`.

pub mod bootstrap;
pub mod config;
pub mod reaper;

pub use bootstrap::{ComposedApp, compose_application};
pub use config::DifundiConfig;
pub use reaper::spawn_reaper;
