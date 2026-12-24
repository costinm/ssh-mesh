// X.509 certificate validation for mTLS

use super::AuthResult;
use anyhow::Result;
use log::warn;
use x509_parser::prelude::*;

/// Validate an X.509 certificate and extract identity
pub fn validate_x509_certificate(
    cert_der: &[u8],
    _ca_cert_der: Option<&[u8]>,
) -> Result<AuthResult> {
    let (_, cert) = X509Certificate::from_der(cert_der)?;

    // Check expiration
    let now = chrono::Utc::now().timestamp();
    if cert.validity().not_before.timestamp() > now || cert.validity().not_after.timestamp() < now {
        warn!("Certificate is expired or not yet valid");
        return Ok(AuthResult::reject());
    }

    // Extract identity from CN (Common Name)
    let identity = extract_common_name(&cert).unwrap_or_else(|| "unknown".to_string());

    // Note: CA chain verification is handled by the TLS layer (rustls)
    // x509-parser is used for identity extraction only

    // Extract extensions as options
    let options = extract_extensions(&cert);

    Ok(AuthResult::accept(identity, options))
}

/// Extract the peer identity string from a DER-encoded leaf certificate.
///
/// Prefers the first Subject Alternative Name (`RFC822Name`, `URI`, or
/// `DNSName`), falling back to the subject Common Name.
pub fn extract_peer_identity(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::RFC822Name(value) if !value.trim().is_empty() => {
                    return Some(value.trim().to_owned());
                }
                GeneralName::URI(value) if !value.trim().is_empty() => {
                    return Some(value.trim().to_owned());
                }
                GeneralName::DNSName(value) if !value.trim().is_empty() => {
                    return Some(value.trim().to_owned());
                }
                _ => {}
            }
        }
    }
    extract_common_name(&cert)
}

/// Extract the Common Name from the certificate subject
fn extract_common_name(cert: &X509Certificate) -> Option<String> {
    for rdn in cert.subject().iter() {
        for attr in rdn.iter() {
            if attr.attr_type() == &oid_registry::OID_X509_COMMON_NAME
                && let Ok(cn) = attr.attr_value().as_str()
            {
                return Some(cn.to_string());
            }
        }
    }
    None
}

/// Extract relevant extensions as a comma-separated options string
fn extract_extensions(cert: &X509Certificate) -> Option<String> {
    let mut opts = Vec::new();

    // Check for key usage
    if let Ok(Some(ku)) = cert.key_usage() {
        if ku.value.digital_signature() {
            opts.push("digitalSignature".to_string());
        }
        if ku.value.key_encipherment() {
            opts.push("keyEncipherment".to_string());
        }
        if ku.value.key_agreement() {
            opts.push("keyAgreement".to_string());
        }
    }

    // Check for extended key usage
    if let Ok(Some(eku)) = cert.extended_key_usage() {
        if eku.value.client_auth {
            opts.push("clientAuth".to_string());
        }
        if eku.value.server_auth {
            opts.push("serverAuth".to_string());
        }
    }

    if opts.is_empty() {
        None
    } else {
        Some(opts.join(","))
    }
}
