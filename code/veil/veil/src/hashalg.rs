//! The two hashes a signature can name, chosen at run time: chapter 4's
//! SHA-256 and SHA-384.

use crate::hmac::hmac;
use crate::sha256::{Sha256, sha256};
use crate::sha384::{Sha384, sha384};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    /// "sha256" or "sha384", as openssl and veil's commands spell them.
    pub fn from_name(name: &str) -> Option<HashAlg> {
        match name {
            "sha256" => Some(HashAlg::Sha256),
            "sha384" => Some(HashAlg::Sha384),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha384 => "sha384",
        }
    }

    /// Bytes in a fingerprint: 32 or 48.
    pub fn size(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => sha256(data).to_vec(),
            HashAlg::Sha384 => sha384(data).to_vec(),
        }
    }

    pub fn hmac(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => hmac::<Sha256>(key, message),
            HashAlg::Sha384 => hmac::<Sha384>(key, message),
        }
    }
}
