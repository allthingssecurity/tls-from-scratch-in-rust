//! Checking a chain of certificates from a site's certificate up to a
//! root this machine trusts: RFC 5280 section 6.1, cut down to what a
//! web client needs. veil skips revocation, name constraints and
//! policies, and compares names as exact bytes.

use crate::time::Time;
use crate::x509::{AltName, Certificate, KEY_CERT_SIGN, SERVER_AUTH};

/// Each step checked, as a line of text, and the verdict.
pub struct Outcome {
    pub log: Vec<String>,
    pub verdict: Result<(), String>,
}

/// RFC 9525 6.3: labels compared without regard to case; `*` only as
/// the whole leftmost label, standing for exactly one label.
pub fn dns_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(rest) if !rest.contains('*') => match host.split_once('.') {
            Some((first, tail)) => !first.is_empty() && tail == rest,
            None => false,
        },
        Some(_) => false,
        None => !pattern.contains('*') && pattern == host,
    }
}

/// The subjectAltName entry that matches `host` (a DNS name or an IP
/// address); the subject's CN is never used (RFC 9525 2).
pub fn host_match(cert: &Certificate, host: &str) -> Option<String> {
    let ip: Option<std::net::IpAddr> = host.parse().ok();
    cert.alt_names.iter().find_map(|alt| match (alt, ip) {
        (AltName::Dns(name), None) if dns_matches(name, host) => {
            Some(format!("DNS:{name}"))
        }
        (AltName::Ip(bytes), Some(ip)) if ip_bytes(ip) == *bytes => {
            Some(format!("IP:{ip}"))
        }
        _ => None,
    })
}

fn ip_bytes(ip: std::net::IpAddr) -> Vec<u8> {
    match ip {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// The CN part of a name, short enough for one line.
pub fn short(cert: &Certificate) -> String {
    let text = &cert.subject.text;
    match text.rfind("CN=") {
        Some(i) => text[i..].to_string(),
        None => text.clone(),
    }
}

fn day(t: Time) -> String {
    t.to_string()[..10].to_string()
}

/// Checks every certificate gets: its dates, and no critical extension
/// veil cannot read (RFC 5280 4.2).
fn dates(cert: &Certificate, now: Time) -> Result<String, String> {
    let span = format!("{} to {}", day(cert.not_before), day(cert.not_after));
    if now < cert.not_before {
        return Err(format!("not valid yet: {span}"));
    }
    if now > cert.not_after {
        return Err(format!("expired: valid {span}, checked {}", day(now)));
    }
    if let Some(e) = cert.extensions.iter().find(|e| e.critical && !e.known) {
        return Err(format!("unknown critical extension {}", e.oid));
    }
    Ok(span)
}

/// An issuer must be allowed to sign certificates (RFC 5280 6.1.4 k, l,
/// n): basicConstraints CA:TRUE, room under its pathLen for the CAs
/// already below it, and keyCertSign if it has keyUsage.
fn issuer_checks(ca: &Certificate, below: u64) -> Result<String, String> {
    let mut said = Vec::new();
    match ca.ca {
        Some((true, len)) => {
            if len.is_some_and(|n| below > n) {
                return Err(format!(
                    "pathLen {} but {below} below",
                    len.unwrap()
                ));
            }
            said.push("CA:TRUE".to_string());
        }
        // old version 1 roots carry no extensions at all
        None if ca.version == 1 => said.push("version 1".to_string()),
        _ => return Err(format!("{} may not sign: not CA:TRUE", short(ca))),
    }
    if let Some(bits) = ca.key_usage {
        if bits & KEY_CERT_SIGN == 0 {
            return Err(format!("{}: keyUsage lacks keyCertSign", short(ca)));
        }
        said.push("keyCertSign".to_string());
    }
    Ok(said.join(", "))
}

/// Walk from the site's certificate (`sent[0]`) up, one issuer at a
/// time: a root in `roots` ends the walk; otherwise the next issuer
/// must be among the certificates the site sent.
pub fn verify_chain(
    host: &str,
    sent: &[Certificate],
    roots: &[Certificate],
    now: Time,
) -> Outcome {
    let mut log = Vec::new();
    let verdict = walk(host, sent, roots, now, &mut log);
    Outcome { log, verdict }
}

fn walk(
    host: &str,
    sent: &[Certificate],
    roots: &[Certificate],
    now: Time,
    log: &mut Vec<String>,
) -> Result<(), String> {
    let leaf = sent.first().ok_or("no certificate")?;
    log.push(format!("[0] {}", short(leaf)));
    let Some(matched) = host_match(leaf, host) else {
        return Err(format!("name: {host} is not among its names"));
    };
    log.push(format!("    name {host}: matches {matched}"));
    if let Some(uses) = &leaf.ext_key_usage
        && !uses.iter().any(|u| u == SERVER_AUTH)
    {
        return Err("extKeyUsage lacks serverAuth".to_string());
    }
    let span = dates(leaf, now)?;
    log.push(format!("    valid {span}: ok on {}", day(now)));
    let (mut current, mut at) = (leaf, 0);
    let mut used = vec![false; sent.len()];
    used[0] = true;
    for below in 0..8 {
        // a root this machine trusts, with the right name and key?
        let root = roots.iter().find(|r| {
            r.subject.der == current.issuer.der
                && current.signed_by(&r.key).is_ok()
        });
        if let Some(root) = root {
            log.push(format!("root {}, in the trust store", short(root)));
            vouch(log, current, at, root, below, now)?;
            let unused: Vec<String> = (0..sent.len())
                .filter(|&i| !used[i])
                .map(|i| format!("[{i}]"))
                .collect();
            if !unused.is_empty() {
                log.push(format!("not needed: {}", unused.join(" ")));
            }
            return Ok(());
        }
        // if not, the issuer must be one of the certificates sent
        let Some(i) = (0..sent.len())
            .find(|&i| !used[i] && sent[i].subject.der == current.issuer.der)
        else {
            let issuer = &current.issuer.text;
            return Err(format!("issuer not sent and not trusted: {issuer}"));
        };
        log.push(format!("[{i}] {}", short(&sent[i])));
        vouch(log, current, at, &sent[i], below, now)?;
        used[i] = true;
        (current, at) = (&sent[i], i);
    }
    Err("chain longer than 8 certificates".to_string())
}

/// One link: `issuer` signed certificate number `at`, may sign, and is
/// in its dates.
fn vouch(
    log: &mut Vec<String>,
    cert: &Certificate,
    at: usize,
    issuer: &Certificate,
    below: u64,
    now: Time,
) -> Result<(), String> {
    cert.signed_by(&issuer.key)
        .map_err(|e| format!("signature on [{at}]: {e}"))?;
    let (alg, key) = (cert.sig_alg.name(), issuer.key.describe());
    log.push(format!(
        "    signed [{at}]: {alg}, key {key}: good signature"
    ));
    let can = issuer_checks(issuer, below)?;
    log.push(format!("    {can}; valid {}: ok", dates(issuer, now)?));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        // RFC 9525 6.3, the examples in research/facts.md
        assert!(dns_matches("*.example.com", "www.example.com"));
        assert!(dns_matches("*.example.com", "WWW.Example.COM"));
        assert!(!dns_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_matches("*.example.com", "example.com"));
        assert!(!dns_matches("w*.example.com", "www.example.com"));
        assert!(!dns_matches("www.*.com", "www.example.com"));
        assert!(dns_matches("localhost", "localhost"));
        assert!(!dns_matches("github.com", "api.github.com"));
    }
}
