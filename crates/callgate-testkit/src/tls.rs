//! A TLS listener whose certificate it signed itself (CON-001, #475): a
//! client that checks certificates completes no handshake with it, whatever
//! roots it has. It counts what a client that does not check them would do.
//!
//! The key and the certificate are made at each start, so no private key is
//! in the repository.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

/// What the listener saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// TCP connections taken.
    pub connections: usize,
    /// TLS handshakes completed: the client accepted the certificate.
    pub handshakes: usize,
    /// Connections on which a byte of a request came after the handshake.
    pub requests: usize,
}

#[derive(Default)]
struct Counts {
    connections: AtomicUsize,
    handshakes: AtomicUsize,
    requests: AtomicUsize,
}

/// A TLS listener on a loopback port, until it is dropped.
pub struct SelfSigned {
    address: SocketAddr,
    counts: Arc<Counts>,
    task: tokio::task::JoinHandle<()>,
}

impl SelfSigned {
    /// Starts the listener. It answers each request it can read with a 502.
    ///
    /// # Panics
    ///
    /// When no loopback port can be bound or no key can be made.
    pub async fn start() -> SelfSigned {
        let (certificate, key) = self_signed();
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .expect("the default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .expect("the certificate and its key");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let address = listener.local_addr().expect("the listener's address");
        let counts = Arc::new(Counts::default());
        let counted = Arc::clone(&counts);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counted.connections.fetch_add(1, Ordering::SeqCst);
                let (acceptor, counted) = (acceptor.clone(), Arc::clone(&counted));
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    counted.handshakes.fetch_add(1, Ordering::SeqCst);
                    let mut request = [0u8; 8192];
                    if !matches!(stream.read(&mut request).await, Ok(read) if read > 0) {
                        return;
                    }
                    counted.requests.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        SelfSigned {
            address,
            counts,
            task,
        }
    }

    /// `https://127.0.0.1:<port>`.
    pub fn url(&self) -> String {
        format!("https://{}", self.address)
    }

    /// What it has seen so far.
    pub fn seen(&self) -> Seen {
        Seen {
            connections: self.counts.connections.load(Ordering::SeqCst),
            handshakes: self.counts.handshakes.load(Ordering::SeqCst),
            requests: self.counts.requests.load(Ordering::SeqCst),
        }
    }
}

impl Drop for SelfSigned {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One DER value: its tag, its length, and `parts` one after another.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match u8::try_from(body.len()) {
        Ok(short) if short < 0x80 => out.push(short),
        Ok(long) => out.extend([0x81, long]),
        Err(_) => {
            let length = u16::try_from(body.len()).expect("a certificate under 64 KiB");
            out.push(0x82);
            out.extend(length.to_be_bytes());
        }
    }
    out.extend(body);
    out
}

/// A new P-256 key, and an X.509 v3 certificate for `127.0.0.1` that the
/// same key signed (RFC 5280, section 4.1).
fn self_signed() -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
    const SEQUENCE: u8 = 0x30;
    const SET: u8 = 0x31;
    const INTEGER: u8 = 0x02;
    const BITS: u8 = 0x03;
    const OCTETS: u8 = 0x04;
    const OID: u8 = 0x06;
    const UTF8: u8 = 0x0c;
    const UTC_TIME: u8 = 0x17;

    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random)
        .expect("a P-256 key");
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .expect("the key just made");

    // ecdsa-with-SHA256, 1.2.840.10045.4.3.2.
    let algorithm = der(
        SEQUENCE,
        &[&der(
            OID,
            &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]],
        )],
    );
    // commonName, 2.5.4.3.
    let common_name = der(
        SEQUENCE,
        &[
            &der(OID, &[&[0x55, 0x04, 0x03]]),
            &der(UTF8, &[b"callgate-testkit"]),
        ],
    );
    let name = der(SEQUENCE, &[&der(SET, &[&common_name])]);
    let validity = der(
        SEQUENCE,
        &[
            &der(UTC_TIME, &[b"260101000000Z"]),
            &der(UTC_TIME, &[b"490101000000Z"]),
        ],
    );
    // id-ecPublicKey, 1.2.840.10045.2.1, on prime256v1, 1.2.840.10045.3.1.7.
    let curve = der(
        SEQUENCE,
        &[
            &der(OID, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]]),
            &der(OID, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]]),
        ],
    );
    let public = der(
        SEQUENCE,
        &[&curve, &der(BITS, &[&[0], key.public_key().as_ref()])],
    );
    // subjectAltName, 2.5.29.17: the IP address 127.0.0.1.
    let address = der(SEQUENCE, &[&der(0x87, &[&[127, 0, 0, 1]])]);
    let alternative = der(
        SEQUENCE,
        &[&der(OID, &[&[0x55, 0x1d, 0x11]]), &der(OCTETS, &[&address])],
    );
    let to_sign = der(
        SEQUENCE,
        &[
            &der(0xa0, &[&der(INTEGER, &[&[2]])]),
            &der(INTEGER, &[&[1]]),
            &algorithm,
            &name,
            &validity,
            &name,
            &public,
            &der(0xa3, &[&der(SEQUENCE, &[&alternative])]),
        ],
    );
    let signature = key.sign(&random, &to_sign).expect("a signature");
    let certificate = der(
        SEQUENCE,
        &[
            &to_sign,
            &algorithm,
            &der(BITS, &[&[0], signature.as_ref()]),
        ],
    );
    (
        CertificateDer::from(certificate),
        PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The listener can tell the two clients apart: one that takes any
    /// certificate completes the handshake and is answered, and one that
    /// checks it, with no roots of its own, does neither.
    #[tokio::test]
    async fn con_001_the_listener_counts_a_client_that_checks_nothing() {
        let listener = SelfSigned::start().await;
        let none = Seen {
            connections: 0,
            handshakes: 0,
            requests: 0,
        };
        assert_eq!(listener.seen(), none);

        let checks = reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only([])
            .build()
            .expect("a client");
        checks
            .get(listener.url())
            .send()
            .await
            .expect_err("nobody signed the certificate");
        assert_eq!(
            listener.seen(),
            Seen {
                connections: 1,
                ..none
            }
        );

        let checks_nothing = reqwest::Client::builder()
            .no_proxy()
            .tls_danger_accept_invalid_certs(true)
            .build()
            .expect("a client");
        let answer = checks_nothing
            .get(listener.url())
            .send()
            .await
            .expect("an answer");
        assert_eq!(answer.status().as_u16(), 502);
        assert_eq!(
            listener.seen(),
            Seen {
                connections: 2,
                handshakes: 1,
                requests: 1
            }
        );
    }
}
