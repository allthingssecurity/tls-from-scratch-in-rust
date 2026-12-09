//! A TLS 1.3 client: one handshake with X25519 and AES-128-GCM, then
//! sealed application data both ways through a `Connection`.

use crate::random::random_bytes;
use crate::tls::alert;
use crate::tls::conn::{Connection, TlsError, bad, fail};
use crate::tls::handshake as hs;
use crate::tls::keys::{
    Schedule, Transcript, certificate_verify_content, verify_data,
};
use crate::tls::record;
use crate::tls::verify::{self, Trust};
use crate::x25519;
use std::net::TcpStream;
use std::time::Instant;

/// Run the handshake with the server at the other end of `stream`,
/// offering the ALPN `protocols`. `log` hears one line per step.
pub fn connect(
    stream: TcpStream,
    host: &str,
    protocols: &[&str],
    trust: &Trust,
    log: &mut dyn FnMut(String),
) -> Result<Connection, TlsError> {
    let mut c = Connection::new(stream);
    match handshake(&mut c, host, protocols, trust, log) {
        Ok(()) => Ok(c),
        Err(TlsError::Sent(code, why)) => {
            log(format!("-> Alert: {} ({code})", alert::name(code)));
            // tell the server why, sealed if keys are in place
            c.send_alert(code);
            Err(TlsError::Sent(code, why))
        }
        Err(e) => Err(e),
    }
}

fn handshake(
    c: &mut Connection,
    host: &str,
    protocols: &[&str],
    trust: &Trust,
    log: &mut dyn FnMut(String),
) -> Result<(), TlsError> {
    // 1. hello with my key share
    let private: [u8; 32] = random_32()?;
    let public = x25519::public_key(&private);
    let random = random_32()?;
    // a 32-byte session id: middlebox compatibility (RFC 9846 E.4)
    let session_id = random_32()?;
    let hello =
        hs::client_hello(&random, &session_id, &public, host, protocols);
    c.send_record(record::HANDSHAKE, &hello)?;
    let mut transcript = Transcript::default();
    transcript.add(&hello);
    log(format!("-> ClientHello, {} bytes", hello.len()));

    // 2. hello with yours
    let msg = c.expect(hs::SERVER_HELLO, log)?;
    let sh = hs::parse_server_hello(&msg[4..])?;
    if sh.random == hs::HELLO_RETRY_REQUEST {
        // the server wants a key share for a group veil did not offer
        log("<- HelloRetryRequest".into());
        return fail(alert::HANDSHAKE_FAILURE, "veil offers only x25519");
    }
    if sh.session_id != session_id {
        return fail(alert::ILLEGAL_PARAMETER, "session id not echoed");
    }
    if sh.version != hs::TLS13 {
        return fail(alert::PROTOCOL_VERSION, "not TLS 1.3");
    }
    if sh.cipher_suite != hs::TLS_AES_128_GCM_SHA256
        || sh.key_share.0 != hs::X25519
    {
        return fail(alert::ILLEGAL_PARAMETER, "suite or group not offered");
    }
    let theirs: [u8; 32] =
        sh.key_share.1.as_slice().try_into().map_err(|_| {
            bad(alert::ILLEGAL_PARAMETER, "X25519 key is 32 bytes")
        })?;
    let shared = x25519::shared_secret(&private, &theirs)
        .map_err(|_| bad(alert::ILLEGAL_PARAMETER, "zero shared secret"))?;
    transcript.add(&msg);
    log("<- ServerHello: TLS_AES_128_GCM_SHA256, x25519".into());

    // 3. from now on everything is sealed
    let schedule = Schedule::new(&shared, &transcript.hash());
    c.set_read_keys(&schedule.server_handshake);
    let msg = c.expect(hs::ENCRYPTED_EXTENSIONS, log)?;
    let exts = hs::parse_encrypted_extensions(&msg[4..])?;
    let chosen = hs::chosen_protocol(&msg[4..])?;
    transcript.add(&msg);
    let names: Vec<String> = exts.into_iter().map(hs::extension_name).collect();
    let shown = if names.is_empty() {
        "(none)".to_string()
    } else {
        names.join(", ")
    };
    log(format!("<- EncryptedExtensions: {shown}"));
    if let Some(p) = &chosen {
        if !protocols.contains(&p.as_str()) {
            return fail(alert::ILLEGAL_PARAMETER, "ALPN: not offered");
        }
        log(format!("   ALPN: the server picked {p}"));
    }

    // 4. here's my certificate
    let msg = c.expect(hs::CERTIFICATE, log)?;
    let certs = hs::parse_certificate(&msg[4..])?;
    let started = Instant::now();
    let leaf = verify::chain(&certs, host, trust, log)?;
    let mut checking = started.elapsed();
    transcript.add(&msg);

    // 5. here's proof I hold its key
    let msg = c.expect(hs::CERTIFICATE_VERIFY, log)?;
    let (scheme, signature) = hs::parse_certificate_verify(&msg[4..])?;
    let content = certificate_verify_content(&transcript.hash(), true);
    let started = Instant::now();
    verify::signature(&leaf, scheme, &content, &signature)?;
    checking += started.elapsed();
    transcript.add(&msg);
    log(format!(
        "<- CertificateVerify: {}, valid",
        verify::name(scheme)
    ));
    log(format!(
        "   (checking the chain and this signature: {:.1} ms)",
        checking.as_secs_f64() * 1000.0
    ));

    // 6. here's proof we saw the same conversation
    let msg = c.expect(hs::FINISHED, log)?;
    let expected = verify_data(&schedule.server_handshake, &transcript.hash());
    if !crate::ct::eq(&msg[4..], &expected) {
        return fail(alert::DECRYPT_ERROR, "server Finished is wrong");
    }
    transcript.add(&msg);
    log("<- Finished: equal to veil's own".into());

    // the application keys come from the transcript up to here
    let (client_app, server_app) = schedule.application(&transcript.hash());
    // the dummy ChangeCipherSpec of compatibility mode, then my proof
    c.send_dummy_ccs()?;
    c.set_write_keys(&schedule.client_handshake);
    let mine = verify_data(&schedule.client_handshake, &transcript.hash());
    c.send_record(record::HANDSHAKE, &hs::message(hs::FINISHED, &mine))?;
    log("-> Finished".into());
    c.start_application(server_app, client_app);
    Ok(())
}

pub fn random_32() -> Result<[u8; 32], TlsError> {
    Ok(random_bytes(32)?.try_into().expect("32 bytes"))
}
