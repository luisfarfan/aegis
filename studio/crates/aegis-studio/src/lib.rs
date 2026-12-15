//! The Studio window as a library, so that tests/visual.rs can render the real views.

pub mod app;
pub mod bench;
pub mod brand;
pub mod graph;
pub mod settings;
pub mod sheets;
pub mod ui;
#[cfg(test)]
mod ui_tests;
pub mod views;
