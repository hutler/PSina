//! Diagnostic resources for the PSina server.

/// Diagnostic HTML compiled into the binary from local assets.
pub const LAB_PAGE: &str = include_str!(concat!(env!("OUT_DIR"), "/lab.html"));
