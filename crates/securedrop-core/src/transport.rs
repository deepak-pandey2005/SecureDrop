//! QUIC and TCP transport layer for SecureDrop.
//!
//! QUIC uses ephemeral self-signed TLS certificates because peer authentication and
//! end-to-end confidentiality are enforced at the application layer via SPAKE2 + XChaCha20-Poly1305.

use anyhow::{Context, Result};
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream, ServerConfig};
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

const ALPN_SECUREDROP: &[u8] = b"securedrop/1";

/// Skip TLS certificate chain verification at the QUIC layer because E2EE + peer verification
/// is handled by SPAKE2 PAKE inside the encrypted tunnel.
#[derive(Debug)]
struct EphemeralCertVerifier;

impl ServerCertVerifier for EphemeralCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

fn generate_ephemeral_server_config() -> Result<ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec!["securedrop.local".into()])
        .context("failed to generate ephemeral TLS cert")?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)?;
    tls_config.alpn_protocols = vec![ALPN_SECUREDROP.to_vec()];

    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)?;
    Ok(ServerConfig::with_crypto(Arc::new(quic_tls)))
}

fn build_client_config() -> Result<ClientConfig> {
    let mut tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(EphemeralCertVerifier))
    .with_no_client_auth();
    tls_config.alpn_protocols = vec![ALPN_SECUREDROP.to_vec()];

    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)?;
    Ok(ClientConfig::new(Arc::new(quic_tls)))
}

/// Wrapper around a Quinn QUIC endpoint supporting both incoming and outgoing connections.
pub struct QuicEndpoint {
    endpoint: Endpoint,
}

impl QuicEndpoint {
    /// Bind a QUIC server + client endpoint on `bind_addr` (e.g. `0.0.0.0:0`).
    pub fn bind(bind_addr: SocketAddr) -> Result<Self> {
        let server_cfg = generate_ephemeral_server_config()?;
        let mut endpoint = Endpoint::server(server_cfg, bind_addr)
            .context("failed to bind QUIC endpoint")?;
        endpoint.set_default_client_config(build_client_config()?);
        Ok(Self { endpoint })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.endpoint.local_addr().map_err(Into::into)
    }

    /// Connect to a remote peer over QUIC and open a bidirectional stream.
    pub async fn connect(&self, addr: SocketAddr) -> Result<PeerConnection> {
        let conn = self
            .endpoint
            .connect(addr, "securedrop.local")?
            .await
            .context("QUIC handshake failed")?;
        let (tx, rx) = conn.open_bi().await.context("failed to open QUIC bi-stream")?;
        Ok(PeerConnection::Quic {
            _conn: conn,
            tx,
            rx,
        })
    }

    /// Accept the next incoming QUIC connection and its primary bidirectional stream.
    pub async fn accept(&self) -> Result<PeerConnection> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .context("QUIC endpoint closed")?;
        let conn = incoming.await.context("incoming QUIC handshake failed")?;
        let (tx, rx) = conn
            .accept_bi()
            .await
            .context("failed to accept QUIC bi-stream")?;
        Ok(PeerConnection::Quic {
            _conn: conn,
            tx,
            rx,
        })
    }
}

/// Unified peer connection over either QUIC or TCP fallback.
pub enum PeerConnection {
    Quic {
        _conn: quinn::Connection,
        tx: SendStream,
        rx: RecvStream,
    },
    Tcp {
        stream: TcpStream,
    },
}

impl PeerConnection {
    /// Connect via TCP fallback.
    pub async fn connect_tcp(addr: SocketAddr) -> Result<Self> {
        let stream = TcpStream::connect(addr)
            .await
            .context("TCP connect failed")?;
        Ok(Self::Tcp { stream })
    }

    /// Accept a single TCP fallback connection.
    pub async fn accept_tcp(listener: &TcpListener) -> Result<Self> {
        let (stream, _) = listener.accept().await.context("TCP accept failed")?;
        Ok(Self::Tcp { stream })
    }
}
