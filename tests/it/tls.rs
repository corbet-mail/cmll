// SPDX-FileCopyrightText: 2026 Julian Y. Richard Corbet
// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception

//! https against a certificate authority made for the test.

use crate::fake::session;
use cmll::{Client, Error, Login, Secret};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::PrivateKeyDer;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

fn authority() -> (String, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let pem = params.self_signed(&key).unwrap().pem();
    (pem, Issuer::new(params, key))
}

/// Serves the session over TLS with a certificate for 127.0.0.1 signed by `issuer`.
fn server(issuer: &Issuer<'static, KeyPair>) -> String {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, issuer)
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let base = url.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let connection = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, tcp.unwrap());
            let mut seen = Vec::new();
            let mut byte = [0];
            // A client that refuses the certificate ends the reading.
            while !seen.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
                seen.push(byte[0]);
            }
            let body = session(&base, json!({})).to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }
    });
    url
}

#[test]
fn only_the_given_authority_is_trusted() {
    let (ca, issuer) = authority();
    let (other, _) = authority();
    let url = server(&issuer);
    let login = Login::basic(&url, "someone@example.org", Secret::new("pw"))
        .retry(0, std::time::Duration::ZERO);

    let client = Client::connect(&login.clone().ca_pem(ca)).unwrap();
    assert_eq!(client.accounts().len(), 2);

    for untrusting in [login.clone(), login.clone().ca_pem(other)] {
        let e = Client::connect(&untrusting).err().unwrap();
        assert!(matches!(e, Error::Transport(_)), "{e}");
    }
    let e = Client::connect(&login.ca_pem("nothing here"))
        .err()
        .unwrap();
    assert!(matches!(e, Error::Login(_)), "{e}");
}
