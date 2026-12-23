//! The suite's client TLS floor: TLS 1.2 or later, system roots, SHA-2 signatures, RSA of at
//! least 2048 real bits and EC of at least 256, for every presented certificate and every root.
//! Post-quantum hybrid key exchange (X25519MLKEM768) is offered first.

use std::sync::Arc;

use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use x509_parser::{prelude::*, public_key::PublicKey};

use crate::error::{Error, Result};

/// True when the certificate's own key is at or above the floor. The library behind rustls has
/// its own limits, which may move and do not cover a certificate that it did not need for the chain.
pub fn key_meets_floor(der: &[u8]) -> bool {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    match cert.public_key().parsed() {
        Ok(PublicKey::RSA(k)) => {
            let m: &[u8] = k.modulus;
            let m = &m[m.iter().take_while(|b| **b == 0).count()..];
            let bits =
                (m.len() * 8).saturating_sub(m.first().map_or(0, |b| b.leading_zeros() as usize));
            bits >= 2048
        }
        Ok(PublicKey::EC(k)) => k.key_size() >= 256,
        // Ed25519
        _ => cert.public_key().algorithm.algorithm.to_id_string() == "1.3.101.112",
    }
}

#[derive(Debug)]
struct FloorVerifier(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for FloorVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if !std::iter::once(end_entity)
            .chain(intermediates)
            .all(|c| key_meets_floor(c))
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        self.0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

pub fn config_with_roots(
    certs: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(certs.into_iter().filter(|c| key_meets_floor(c)));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| Error::Tls)?;
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| Error::Tls)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(FloorVerifier(inner)))
        .with_no_client_auth();
    Ok(config)
}

/// System roots only. Fails closed when they cannot be read.
pub fn system_config() -> Result<ClientConfig> {
    config_with_roots(rustls_native_certs::load_native_certs().certs)
}
