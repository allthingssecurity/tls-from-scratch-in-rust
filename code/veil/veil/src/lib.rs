//! veil: TLS 1.3 from scratch, for learning. The chapters fill it in.

pub mod aes;
pub mod ctr;
pub mod random;
pub mod xor;

/// The library's version, printed by `veil --version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
