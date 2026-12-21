//! Shared error types.

/// A thread-safe error used at Tower service boundaries.
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
