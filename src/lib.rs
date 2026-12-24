//! Offline compatibility probes for PSina. This crate runs no network service.

/// Diagnostic HTML compiled into the binary from local assets.
pub const LAB_PAGE: &str = include_str!(concat!(env!("OUT_DIR"), "/lab.html"));
