// TLS server runtime

use anyhow::Result;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use log::{info, warn};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use std::fs;
use std::io::{BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::debug;
use x509_parser::prelude::*;

/// Return the process-default rustls CryptoProvider, falling back to `ring`.
///
/// `ssh-mesh` intentionally uses `ring` for static musl portability; rustls 0.23.48
/// deprecated `ring::default_provider()` solely due to lack of post-quantum support.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

pub struct TlsServer {
    pub acceptor: TlsAcceptor,
    pub addr: String,
}

impl TlsServer {
    pub fn new(
        server_cert_path: &Path,
        server_key_path: &Path,
        ca_cert_path: Option<&Path>,
        listen_addr: &str,
    ) -> Result<Self> {
        let certs = load_certs(server_cert_path)?;
        let key = load_key(server_key_path)?;

        let provider = crypto_provider();
        let mut config = if let Some(ca_path) = ca_cert_path {
            let ca_certs = load_certs(ca_path)?;
            let mut root_cert_store = rustls::RootCertStore::empty();
            for cert in ca_certs {
                root_cert_store.add(cert)?;
            }

            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(root_cert_store), provider.clone())
                    .build()?;

            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)?
        } else {
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(certs, key)?
        };

        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            addr: listen_addr.to_string(),
        })
    }

    pub async fn run(self) -> Result<()> {
        let listener = TcpListener::bind(&self.addr).await?;
        info!("TLS server listening on {}", self.addr);

        loop {
            let (stream, peer_addr) = listener.accept().await?;
            let acceptor = self.acceptor.clone();

            tokio::spawn(async move {
                match acceptor.accept(stream).await {
                    Ok(tls_stream) => {
                        debug!("Accepted TLS connection from {}", peer_addr);
                        if let Err(e) = handle_tls_connection(tls_stream).await {
                            warn!("Error handling TLS connection from {}: {}", peer_addr, e);
                        }
                    }
                    Err(e) => {
                        warn!("Failed to accept TLS connection from {}: {}", peer_addr, e);
                    }
                }
            });
        }
    }
}

async fn handle_tls_connection(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Result<()> {
    let (_inner, connection) = stream.get_mut();

    let client_identity = if let Some(certs) = connection.peer_certificates() {
        if !certs.is_empty() {
            let cert_der = &certs[0];
            match X509Certificate::from_der(cert_der) {
                Ok((_, cert)) => cert.subject().to_string(),
                Err(_) => "unknown-cert".to_string(),
            }
        } else {
            "no-cert".to_string()
        }
    } else {
        "anonymous".to_string()
    };

    info!("Handling connection from client: {}", client_identity);

    let mut buf = [0u8; 1024];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }

        let msg = String::from_utf8_lossy(&buf[..n]);
        debug!("Received: {}", msg);

        let response = format!("Echo: {} (Identity: {})\n", msg, client_identity);
        stream.write_all(response.as_bytes()).await?;
    }

    Ok(())
}

pub async fn run_axum_https_server(
    port: u16,
    acceptor: TlsAcceptor,
    app: axum::Router,
) -> Result<()> {
    let addr = format!("0.0.0.0:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    run_axum_https_listener(listener, acceptor, app).await
}

pub async fn run_axum_https_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: axum::Router,
) -> Result<()> {
    info!("HTTPS server listening on {}", listener.local_addr()?);

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    warn!("TLS handshake failed from {}: {:?}", peer_addr, e);
                    return;
                }
            };

            let connection = tls_stream.get_ref().1;
            let server_name = connection.server_name().unwrap_or("(none)").to_owned();
            let protocol = connection
                .alpn_protocol()
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .unwrap_or_else(|| "(none)".to_owned());
            let app = if let Some(cert_der) = connection
                .peer_certificates()
                .and_then(|certs| certs.first())
                && let Some(name) = super::x509::extract_peer_identity(cert_der.as_ref())
            {
                app.layer(axum::Extension(crate::httpauth::Identity {
                    name,
                    method: crate::httpauth::AuthMethod::Mtls,
                }))
            } else {
                app
            };
            let io = TokioIo::new(tls_stream);

            if let Err(err) = auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(
                    io,
                    hyper_util::service::TowerToHyperService::new(app),
                )
                .await
            {
                warn!(
                    "Error serving HTTPS connection from {} (sni={}, alpn={}): {:?}",
                    peer_addr, server_name, protocol, err
                );
            }
        });
    }
}

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    Ok(certs)
}

pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file = fs::File::open(path)?;
    let mut reader = BufReader::new(file);

    loop {
        match rustls_pemfile::read_one(&mut reader)? {
            Some(rustls_pemfile::Item::Sec1Key(key)) => return Ok(PrivateKeyDer::Sec1(key)),
            Some(rustls_pemfile::Item::Pkcs1Key(key)) => return Ok(PrivateKeyDer::Pkcs1(key)),
            Some(rustls_pemfile::Item::Pkcs8Key(key)) => return Ok(PrivateKeyDer::Pkcs8(key)),
            None => break,
            _ => continue,
        }
    }

    if let Ok(key_pem) = fs::read_to_string(path)
        && let Ok(ssh_key) = ssh_key::PrivateKey::from_openssh(&key_pem)
        && let Ok(pkcs8_pem) = super::keys::ssh_to_pkcs8_pem(&ssh_key)
    {
        let mut pkcs8_reader = BufReader::new(pkcs8_pem.as_bytes());
        if let Some(rustls_pemfile::Item::Pkcs8Key(key)) = rustls_pemfile::read_one(&mut pkcs8_reader)? {
            return Ok(PrivateKeyDer::Pkcs8(key));
        }
    }

    Err(anyhow::anyhow!("No private key found in {:?}", path))
}

fn tls_hostname() -> String {
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(content) = fs::read_to_string(path) {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "localhost".to_string()
}

// TODO: Provision CA-signed machine certificates using a shared mesh CA
// instead of auto-generated self-signed certificates, and reuse that CA
// trust root more broadly (mTLS peer identity, package/CFS image
// signatures, and workload certs).
pub fn ensure_self_signed_tls_identity(cert_path: &Path, key_path: &Path) -> Result<bool> {
    if cert_path.exists() && key_path.exists() {
        return Ok(false);
    }

    if !key_path.exists() {
        if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let ssh_key = ssh_key::PrivateKey::random(
            &mut rand::rng(),
            ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        )?;
        let pkcs8_pem = super::keys::ssh_to_pkcs8_pem(&ssh_key)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(key_path)?.write_all(pkcs8_pem.as_bytes())?;
        super::keys::set_permissions(key_path)?;
        info!("Generated TLS private key at {}", key_path.display());
    }

    let key_pem = fs::read_to_string(key_path)?;
    let key_pair = match KeyPair::from_pem(&key_pem) {
        Ok(pair) => pair,
        Err(_) => {
            let ssh_key = ssh_key::PrivateKey::from_openssh(&key_pem)?;
            let pkcs8_pem = super::keys::ssh_to_pkcs8_pem(&ssh_key)?;
            KeyPair::from_pem(&pkcs8_pem)?
        }
    };

    let cn = tls_hostname();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, &cn);
    if let Ok(dns) = cn.clone().try_into() {
        params.subject_alt_names.push(SanType::DnsName(dns));
    }
    if cn != "localhost"
        && let Ok(dns) = "localhost".to_string().try_into()
    {
        params.subject_alt_names.push(SanType::DnsName(dns));
    }
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)));

    let cert = params.self_signed(&key_pair)?;
    if let Some(parent) = cert_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(cert_path, cert.pem())?;
    info!(
        "Generated self-signed TLS certificate at {} (cn={})",
        cert_path.display(),
        cn
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ensure_self_signed_tls_identity_generates_key_and_cert_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("nested").join("id_ecdsa");
        let cert = dir.path().join("nested").join("id_ecdsa.crt");

        assert!(ensure_self_signed_tls_identity(&cert, &key).unwrap());
        assert!(key.exists());
        assert!(cert.exists());
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = TlsServer::new(&cert, &key, None, "127.0.0.1:0").unwrap();
    }

    #[test]
    fn ensure_self_signed_tls_identity_reuses_existing_key() {
        let dir = tempfile::tempdir().unwrap();
        let _ = super::super::keys::load_or_generate_keys_save(dir.path());
        let key = dir.path().join("id_ecdsa");
        let cert = dir.path().join("id_ecdsa.crt");
        let original_key = fs::read(&key).unwrap();

        assert!(ensure_self_signed_tls_identity(&cert, &key).unwrap());
        assert_eq!(fs::read(&key).unwrap(), original_key);
        assert!(cert.exists());
        let _ = TlsServer::new(&cert, &key, None, "127.0.0.1:0").unwrap();
    }

    #[test]
    fn ensure_self_signed_tls_identity_preserves_existing_pair() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("id_ecdsa");
        let cert = dir.path().join("id_ecdsa.crt");

        assert!(ensure_self_signed_tls_identity(&cert, &key).unwrap());
        let original_key = fs::read(&key).unwrap();
        let original_cert = fs::read(&cert).unwrap();

        assert!(!ensure_self_signed_tls_identity(&cert, &key).unwrap());
        assert_eq!(fs::read(&key).unwrap(), original_key);
        assert_eq!(fs::read(&cert).unwrap(), original_cert);
    }

    #[test]
    fn ensure_self_signed_tls_identity_supports_openssh_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("id_ecdsa");
        let cert = dir.path().join("id_ecdsa.crt");
        let ssh_key = ssh_key::PrivateKey::random(
            &mut rand::rng(),
            ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let openssh_pem = ssh_key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        fs::write(&key, openssh_pem.as_bytes()).unwrap();
        super::super::keys::set_permissions(&key).unwrap();
        let original_key = fs::read(&key).unwrap();

        assert!(ensure_self_signed_tls_identity(&cert, &key).unwrap());
        assert_eq!(fs::read(&key).unwrap(), original_key);
        assert!(cert.exists());
        let _ = TlsServer::new(&cert, &key, None, "127.0.0.1:0").unwrap();
    }
}
