//! The server's two proofs, checked with chapters 8 and 9's code: its
//! certificate chain, and its CertificateVerify signature.

use crate::chain;
use crate::hashalg::HashAlg;
use crate::time::Time;
use crate::tls::alert;
use crate::tls::client::TlsError;
use crate::x509::{self, Certificate, PublicKey, SigAlg};

/// What the client trusts: its roots, and the moment it checks dates at.
pub struct Trust {
    pub roots: Vec<Certificate>,
    pub now: Time,
}

/// The names RFC 9846 (4.3.3) gives the schemes veil offers.
pub fn name(scheme: u16) -> &'static str {
    match scheme {
        0x0403 => "ecdsa_secp256r1_sha256",
        0x0503 => "ecdsa_secp384r1_sha384",
        0x0804 => "rsa_pss_rsae_sha256",
        0x0805 => "rsa_pss_rsae_sha384",
        _ => "a scheme veil did not offer",
    }
}

/// The chain the server sent, its own certificate first, checked for
/// `host` by chapter 9's verify_chain. Returns the server's public key.
pub fn chain(
    certs: &[Vec<u8>],
    host: &str,
    trust: &Trust,
    log: &mut dyn FnMut(String),
) -> Result<PublicKey, TlsError> {
    let mut sent = Vec::new();
    for der in certs {
        let cert = Certificate::from_der(der).map_err(|e| {
            TlsError::Sent(alert::BAD_CERTIFICATE, format!("certificate: {e}"))
        })?;
        sent.push(cert);
    }
    log(format!("<- Certificate: {} certificate(s)", sent.len()));
    let outcome = chain::verify_chain(host, &sent, &trust.roots, trust.now);
    for line in &outcome.log {
        log(format!("   {line}"));
    }
    match outcome.verdict {
        Ok(()) => Ok(sent[0].key.clone()),
        Err(why) => {
            // RFC 9846 6.2: unknown_ca for a chain that reaches no root
            // veil trusts, certificate_expired for dates, else
            // bad_certificate
            let code = if why.starts_with("issuer not sent and not trusted") {
                alert::UNKNOWN_CA
            } else if why.starts_with("expired") {
                alert::CERTIFICATE_EXPIRED
            } else {
                alert::BAD_CERTIFICATE
            };
            Err(TlsError::Sent(code, format!("chain: {why}")))
        }
    }
}

/// RFC 9846 4.5.2: check the CertificateVerify signature over `content`
/// with the key from the server's certificate.
pub fn signature(
    key: &PublicKey,
    scheme: u16,
    content: &[u8],
    sig: &[u8],
) -> Result<(), TlsError> {
    let refused = |why: String| {
        TlsError::Sent(
            alert::DECRYPT_ERROR,
            format!("CertificateVerify: {why}"),
        )
    };
    let (alg, curve) = match scheme {
        0x0403 => (SigAlg::Ecdsa(HashAlg::Sha256), "P-256"),
        0x0503 => (SigAlg::Ecdsa(HashAlg::Sha384), "P-384"),
        0x0804 => (SigAlg::RsaPss(HashAlg::Sha256), ""),
        0x0805 => (SigAlg::RsaPss(HashAlg::Sha384), ""),
        _ => return Err(refused(format!("scheme {scheme:04x} not offered"))),
    };
    match (&alg, key) {
        // the scheme names the curve: it must be the certificate's
        (SigAlg::Ecdsa(_), PublicKey::Ec(c, _)) if *c != curve => {
            Err(refused(format!("{} with a {c} key", name(scheme))))
        }
        // RFC 9846 4.3.3: PSS's salt is as long as the hash
        (SigAlg::RsaPss(hash), PublicKey::Rsa(k)) => {
            let salt = k
                .verify_pss(*hash, content, sig)
                .map_err(|e| refused(e.to_string()))?;
            match salt == hash.size() {
                true => Ok(()),
                false => Err(refused(format!("salt of {salt} bytes"))),
            }
        }
        _ => x509::verify(&alg, key, content, sig).map_err(refused),
    }
}
