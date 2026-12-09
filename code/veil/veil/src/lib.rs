//! veil: TLS 1.3 from scratch, for learning. The chapters fill it in.

pub mod aes;
pub mod bignum;
pub mod ca;
pub mod chain;
pub mod ct;
pub mod ctr;
pub mod curve;
pub mod der;
pub mod dh;
pub mod ecdsa;
pub mod gcm;
pub mod hashalg;
pub mod hkdf;
pub mod hmac;
pub mod http;
pub mod pem;
pub mod random;
pub mod rfc6979;
pub mod rsa;
pub mod sha256;
pub mod sha384;
pub mod time;
pub mod tinycurve;
pub mod tls;
pub mod x25519;
pub mod x509;
pub mod xor;

/// The library's version, printed by `veil --version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
