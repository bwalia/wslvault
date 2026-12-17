//! CA and certificate issuance operations using the `rcgen` crate.
//!
//! All functions in this module are synchronous (rcgen is sync) and should be
//! called via `tokio::task::spawn_blocking` when invoked from async handlers.
//!
//! # Certificate serial numbers
//!
//! Serials are generated as random 64-bit integers (printed as lowercase hex)
//! to avoid predictable sequences while staying well within the 20-byte X.509
//! limit.  Each call to `generate_serial` is independent.

use chrono::{DateTime, Duration, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, SanType,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::PkiError;
use crate::types::{KeyType, KeyUsage, PkiRole};

// ---------------------------------------------------------------------------
// Serial generation
// ---------------------------------------------------------------------------

/// Generate a random 64-bit serial number as lowercase hex.
///
/// Cryptographically random via `ring::rand::SystemRandom`.
pub fn generate_serial() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes).expect("OS RNG must be available");
    hex::encode(bytes)
}

// ---------------------------------------------------------------------------
// rcgen algorithm helper
// ---------------------------------------------------------------------------

/// Map our `KeyType` enum to an rcgen `KeyPair`.
///
/// The `KeyPair` owns the private key material; callers who need to persist
/// the private key should call `key_pair.serialize_pem()` immediately and
/// store the result in a `Zeroizing<String>`.
///
/// # RSA support
///
/// RSA key generation via rcgen 0.13 requires the `aws_lc_rs` backend.
/// The default `ring` backend supports ECDSA P-256 only.  Attempting RSA
/// generation with the `ring` backend returns `PkiError::CertGenerationFailed`
/// with a clear message.  Production deployments that require RSA certificates
/// should compile with `rcgen/aws_lc_rs`.
fn generate_key_pair(key_type: &KeyType) -> Result<KeyPair, PkiError> {
    let alg = match key_type {
        KeyType::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        KeyType::Rsa2048 | KeyType::Rsa4096 => &rcgen::PKCS_RSA_SHA256,
    };

    KeyPair::generate_for(alg).map_err(|e| PkiError::CertGenerationFailed {
        reason: format!("key generation failed for {key_type}: {e}"),
    })
}

// ---------------------------------------------------------------------------
// CA generation
// ---------------------------------------------------------------------------

/// Output of a CA generation operation.
pub struct CaOutput {
    /// PEM-encoded self-signed CA certificate.
    pub cert_pem: String,
    /// PEM-encoded CA private key (caller must zeroize after persisting).
    pub key_pem: Zeroizing<String>,
    /// Serial number of the CA certificate (hex).
    pub serial: String,
}

/// Generate a self-signed root CA certificate for a tenant.
///
/// # Parameters
///
/// - `common_name` — Subject CN of the CA, e.g. `"Example Root CA"`.
/// - `ttl_seconds` — Validity period in seconds from now.
/// - `key_type` — Asymmetric key algorithm.
///
/// Returns `CaOutput` on success.
pub fn generate_ca(
    common_name: &str,
    ttl_seconds: i64,
    key_type: &KeyType,
) -> Result<CaOutput, PkiError> {
    let key_pair = generate_key_pair(key_type)?;

    let serial = generate_serial();
    let serial_bytes = hex::decode(&serial).expect("generate_serial returns valid hex");

    let not_before = Utc::now();
    let not_after = not_before + Duration::seconds(ttl_seconds);

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.not_before = rcgen_time(not_before);
    params.not_after = rcgen_time(not_after);
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial_bytes));

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;

    // CA certificates should have the keyCertSign and cRLSign key usages set.
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| PkiError::CertGenerationFailed {
            reason: format!("CA self-sign failed: {e}"),
        })?;

    let cert_pem = cert.pem();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());

    Ok(CaOutput {
        cert_pem,
        key_pem,
        serial,
    })
}

// ---------------------------------------------------------------------------
// Leaf certificate issuance
// ---------------------------------------------------------------------------

/// Output of a leaf certificate issuance.
pub struct IssueOutput {
    /// PEM-encoded leaf certificate.
    pub cert_pem: String,
    /// PEM-encoded leaf private key (caller must zeroize after returning to client).
    pub private_key_pem: Zeroizing<String>,
    /// The CA cert PEM (single-element chain for a one-level hierarchy).
    pub ca_chain_pem: String,
    /// Hex serial of the issued certificate.
    pub serial: String,
    /// UTC expiry time.
    pub not_after: DateTime<Utc>,
}

/// Issue a leaf certificate signed by the tenant CA.
///
/// # Parameters
///
/// - `ca_cert_pem` — PEM of the tenant CA certificate.
/// - `ca_key_pem` — PEM of the tenant CA private key (must be `Zeroizing` so
///   it is wiped after this call).
/// - `role` — Validated role record used to enforce constraints.
/// - `common_name` — Subject CN requested by the caller.
/// - `san_dns_names` — Additional DNS SAN entries.
/// - `san_ip_addrs` — IP address SAN entries (only allowed when `role.allow_ip_sans`).
/// - `ttl_seconds` — Desired lifetime; capped to `role.max_ttl_seconds`.
///
/// # Constraint enforcement
///
/// - `common_name` and each DNS SAN must match `role.allowed_domains` per the
///   `allowed_domains_match` helper below.
/// - IP SANs are rejected when `role.allow_ip_sans` is false.
/// - `ttl_seconds` is silently capped to `role.max_ttl_seconds`; a value of 0
///   or negative falls back to `role.max_ttl_seconds`.
pub fn issue_leaf(
    ca_cert_pem: &str,
    ca_key_pem: &Zeroizing<String>,
    role: &PkiRole,
    common_name: &str,
    san_dns_names: &[String],
    san_ip_addrs: &[std::net::IpAddr],
    ttl_seconds: i64,
) -> Result<IssueOutput, PkiError> {
    // ---- Enforce role constraints -------------------------------------------

    // Validate common_name against role domains.
    check_domain_allowed(role, common_name)?;

    // Validate additional DNS SANs.
    for dns_name in san_dns_names {
        check_domain_allowed(role, dns_name)?;
    }

    // Reject IP SANs when the role does not permit them.
    if !san_ip_addrs.is_empty() && !role.allow_ip_sans {
        return Err(PkiError::RoleConstraintViolated {
            reason: "role does not allow IP SANs".into(),
        });
    }

    // Collect SAN entries.
    let mut subject_alt_names: Vec<SanType> = Vec::new();

    // Always add CN as a DNS SAN for consistency.
    subject_alt_names.push(SanType::DnsName(common_name.try_into().map_err(|_| {
        PkiError::CertGenerationFailed {
            reason: format!("invalid DNS name: {common_name}"),
        }
    })?));

    for dns_name in san_dns_names {
        subject_alt_names.push(SanType::DnsName(dns_name.as_str().try_into().map_err(
            |_| PkiError::CertGenerationFailed {
                reason: format!("invalid DNS SAN: {dns_name}"),
            },
        )?));
    }

    for ip in san_ip_addrs {
        subject_alt_names.push(SanType::IpAddress(*ip));
    }

    let leaf_key = generate_key_pair(&role.key_type)?;
    let (params, serial, not_after) =
        leaf_params(role, common_name, subject_alt_names, ttl_seconds);
    let (ca_cert, ca_key_pair) = ca_issuer(ca_cert_pem, ca_key_pem)?;

    let leaf_cert = params
        .signed_by(&leaf_key, &ca_cert, &ca_key_pair)
        .map_err(|e| PkiError::CertGenerationFailed {
            reason: format!("leaf certificate signing failed: {e}"),
        })?;

    let cert_pem = leaf_cert.pem();
    let private_key_pem = Zeroizing::new(leaf_key.serialize_pem());

    Ok(IssueOutput {
        cert_pem,
        private_key_pem,
        ca_chain_pem: ca_cert_pem.to_string(),
        serial,
        not_after,
    })
}

/// The certificate a role gives `common_name`: that CN alone as the subject,
/// `subject_alt_names`, the role's usages, a fresh serial, and `ttl_seconds`
/// capped to the role's maximum (0 or less means the maximum). `issue_leaf`
/// and `sign_csr` both build here, so a CSR gives only its key and the names
/// checked against the role. Returns the params, the serial and the expiry.
fn leaf_params(
    role: &PkiRole,
    common_name: &str,
    subject_alt_names: Vec<SanType>,
    ttl_seconds: i64,
) -> (CertificateParams, String, DateTime<Utc>) {
    let effective_ttl = if ttl_seconds > 0 && ttl_seconds < role.max_ttl_seconds {
        ttl_seconds
    } else {
        role.max_ttl_seconds
    };
    let serial = generate_serial();
    let serial_bytes = hex::decode(&serial).expect("generate_serial returns valid hex");
    let not_before = Utc::now();
    let not_after = not_before + Duration::seconds(effective_ttl);

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::NoCa;
    params.not_before = rcgen_time(not_before);
    params.not_after = rcgen_time(not_after);
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial_bytes));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.subject_alt_names = subject_alt_names;
    for usage in &role.key_usages {
        match usage {
            KeyUsage::ServerAuth => params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ServerAuth),
            KeyUsage::ClientAuth => params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth),
            KeyUsage::CodeSigning => params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::CodeSigning),
            KeyUsage::EmailProtection => params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::EmailProtection),
            KeyUsage::TimeStamping => params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::TimeStamping),
            KeyUsage::OcspSigning => params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::OcspSigning),
            KeyUsage::DigitalSignature => params
                .key_usages
                .push(rcgen::KeyUsagePurpose::DigitalSignature),
            KeyUsage::KeyEncipherment => params
                .key_usages
                .push(rcgen::KeyUsagePurpose::KeyEncipherment),
        }
    }
    (params, serial, not_after)
}

/// The tenant CA as rcgen's issuer: its certificate rebuilt from
/// `ca_cert_pem` (rcgen signs only with a certificate it built), and its key.
fn ca_issuer(
    ca_cert_pem: &str,
    ca_key_pem: &str,
) -> Result<(rcgen::Certificate, KeyPair), PkiError> {
    let failed = |what: &str, e: rcgen::Error| PkiError::CertGenerationFailed {
        reason: format!("{what}: {e}"),
    };
    let key =
        KeyPair::from_pem(ca_key_pem).map_err(|e| failed("failed to parse CA private key", e))?;
    let cert = CertificateParams::from_ca_cert_pem(ca_cert_pem)
        .map_err(|e| failed("failed to parse CA cert", e))?
        .self_signed(&key)
        .map_err(|e| failed("failed to reconstruct CA cert", e))?;
    Ok((cert, key))
}

// ---------------------------------------------------------------------------
// CSR signing
// ---------------------------------------------------------------------------

/// Output of a CSR-signing operation.
pub struct SignCsrOutput {
    /// PEM-encoded signed certificate.
    pub cert_pem: String,
    /// The CA cert PEM (chain).
    pub ca_chain_pem: String,
    /// Hex serial of the signed certificate.
    pub serial: String,
    /// UTC expiry time.
    pub not_after: DateTime<Utc>,
    /// The certificate's subject CN.
    pub common_name: String,
}

/// Sign a PEM-encoded CSR with the tenant CA. The CSR's key must be of the
/// role's type, and its one CN and every SAN must be allowed by the role.
/// The certificate is built like `issue_leaf`'s: the CN alone as subject, the
/// checked SANs, and the role's usages. Of the rest of the CSR only the public
/// key is used, as it is: not its signature algorithm, nor any extension it
/// requests (basicConstraints, subjectKeyIdentifier, …).
pub fn sign_csr(
    ca_cert_pem: &str,
    ca_key_pem: &Zeroizing<String>,
    role: &PkiRole,
    csr_pem: &str,
    ttl_seconds: i64,
) -> Result<SignCsrOutput, PkiError> {
    let checked = parse_and_validate_csr(role, csr_pem)?;
    let public_key = rcgen::SubjectPublicKeyInfo::from_der(&checked.public_key).map_err(|e| {
        PkiError::InvalidCsr {
            reason: format!("unsupported public key: {e}"),
        }
    })?;
    let (params, serial, not_after) = leaf_params(
        role,
        &checked.common_name,
        checked.subject_alt_names,
        ttl_seconds,
    );

    let (ca_cert, ca_key_pair) = ca_issuer(ca_cert_pem, ca_key_pem)?;
    let signed_cert = params
        .signed_by(&public_key, &ca_cert, &ca_key_pair)
        .map_err(|e| PkiError::CertGenerationFailed {
            reason: format!("CSR signing failed: {e}"),
        })?;

    Ok(SignCsrOutput {
        cert_pem: signed_cert.pem(),
        ca_chain_pem: ca_cert_pem.to_string(),
        serial,
        not_after,
        common_name: checked.common_name,
    })
}

// ---------------------------------------------------------------------------
// CA import
// ---------------------------------------------------------------------------

/// Check a CA before it is imported. `cert_pem` must be exactly one X.509 CA
/// certificate (basicConstraints CA:TRUE; keyCertSign and cRLSign, if it has
/// a keyUsage)
/// within its validity period. `key_pem` must be its private key. And the
/// certificates the engine issues from it must chain to it.
pub fn check_ca_import(cert_pem: &str, key_pem: &str) -> Result<(), PkiError> {
    use x509_parser::prelude::*;

    let invalid_cert = |reason: &str| PkiError::invalid("cert_pem", reason);

    // cert_pem is stored, and served as the CA and as every ca_chain, as
    // given, so nothing may come with the certificate.
    let blocks = ::pem::parse_many(cert_pem).map_err(|e| invalid_cert(&format!("not PEM: {e}")))?;
    let [block] = blocks.as_slice() else {
        return Err(invalid_cert(&format!(
            "must be one PEM block, not {}",
            blocks.len()
        )));
    };
    let text = cert_pem.trim();
    if block.tag() != "CERTIFICATE"
        || !text.starts_with("-----BEGIN CERTIFICATE-----")
        || !text.ends_with("-----END CERTIFICATE-----")
    {
        return Err(invalid_cert(
            "must be one CERTIFICATE PEM block with nothing around it",
        ));
    }
    let (_, cert) = X509Certificate::from_der(block.contents())
        .map_err(|e| invalid_cert(&format!("not an X.509 certificate: {e}")))?;
    if !cert.is_ca() {
        return Err(invalid_cert(
            "not a CA certificate (basicConstraints CA:TRUE is required)",
        ));
    }
    match cert.key_usage() {
        Ok(None) => {}
        Ok(Some(usage)) if usage.value.key_cert_sign() && usage.value.crl_sign() => {}
        _ => {
            return Err(invalid_cert(
                "its keyUsage must allow keyCertSign and cRLSign",
            ))
        }
    }
    if !cert.validity().is_valid() {
        return Err(invalid_cert("it is not within its validity period"));
    }

    KeyPair::from_pem(key_pem).map_err(|e| {
        PkiError::invalid(
            "key_pem",
            format!("not a PKCS#8 private key the engine can use: {e}"),
        )
    })?;
    let (issuer, issuer_key) = ca_issuer(cert_pem, key_pem)
        .map_err(|e| invalid_cert(&format!("the engine cannot issue from it: {e}")))?;

    // Issue a throwaway certificate as issue and sign would. Its issuer must
    // be cert_pem's subject byte for byte (rcgen rebuilds the subject, and
    // collapses repeated attributes such as two OUs), and its signature must
    // verify with cert_pem's public key, which proves key_pem is its key.
    let probe_failed = |e: rcgen::Error| PkiError::CertGenerationFailed {
        reason: format!("test certificate: {e}"),
    };
    let probe_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(probe_failed)?;
    let probe = CertificateParams::default()
        .signed_by(&probe_key, &issuer, &issuer_key)
        .map_err(probe_failed)?;
    let (_, probe) =
        X509Certificate::from_der(probe.der()).map_err(|e| PkiError::CertGenerationFailed {
            reason: format!("test certificate does not parse: {e}"),
        })?;
    if probe.issuer().as_raw() != cert.subject().as_raw() {
        return Err(invalid_cert(
            "certificates issued from it would not chain: the engine cannot reproduce its subject exactly",
        ));
    }
    if probe.verify_signature(Some(cert.public_key())).is_err() {
        return Err(PkiError::invalid(
            "key_pem",
            "is not the private key of cert_pem",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CRL generation
// ---------------------------------------------------------------------------

/// Build a minimal CRL in PEM format listing the provided revoked certificates.
///
/// Each entry contains the serial (hex-decoded to bytes) and the revocation
/// timestamp.  The CRL is signed by the CA and valid for 24 hours from `now`,
/// which the caller takes before it reads `revoked`.
pub fn build_crl_pem(
    ca_cert_pem: &str,
    ca_key_pem: &Zeroizing<String>,
    revoked: &[(String, DateTime<Utc>)],
    now: DateTime<Utc>,
) -> Result<String, PkiError> {
    use rcgen::{CertificateRevocationListParams, RevokedCertParams};

    let (ca_cert, ca_key_pair) = ca_issuer(ca_cert_pem, ca_key_pem)?;

    let next_update = now + Duration::hours(24);

    let mut revoked_certs: Vec<RevokedCertParams> = Vec::new();

    for (serial_hex, revoked_at) in revoked {
        let serial_bytes = hex::decode(serial_hex).map_err(|_| PkiError::CertGenerationFailed {
            reason: format!("invalid serial hex in revocation list: {serial_hex}"),
        })?;

        revoked_certs.push(RevokedCertParams {
            serial_number: rcgen::SerialNumber::from_slice(&serial_bytes),
            revocation_time: rcgen_time(*revoked_at),
            reason_code: None,
            invalidity_date: None,
        });
    }

    let crl_params = CertificateRevocationListParams {
        this_update: rcgen_time(now),
        next_update: rcgen_time(next_update),
        // RFC 5280 5.2.3: the number must increase with each CRL of a CA.
        // CRLs are built on demand by any replica, with no shared counter,
        // so the number is `now` in unix microseconds (thisUpdate is the
        // same instant, in seconds). It grows across restarts and replicas
        // as far as their clocks agree. `now` is taken before the
        // revocations are read, so a CRL holds every revocation made before
        // its number. Any number is above the constant 1 earlier versions used.
        crl_number: rcgen::SerialNumber::from(now.timestamp_micros() as u64),
        issuing_distribution_point: None,
        revoked_certs,
        // The CA's own subjectKeyIdentifier, so that the CRL's
        // authorityKeyIdentifier matches it (an openssl CA's is a SHA-1).
        key_identifier_method: ca_cert.params().key_identifier_method.clone(),
    };

    let crl = crl_params.signed_by(&ca_cert, &ca_key_pair).map_err(|e| {
        PkiError::CertGenerationFailed {
            reason: format!("CRL signing failed: {e}"),
        }
    })?;

    crl.pem().map_err(|e| PkiError::CertGenerationFailed {
        reason: format!("CRL PEM serialization failed: {e}"),
    })
}

// ---------------------------------------------------------------------------
// Domain constraint enforcement
// ---------------------------------------------------------------------------

/// What a CSR contributes to its certificate, once checked against the role.
struct CheckedCsr {
    common_name: String,
    subject_alt_names: Vec<SanType>,
    /// The CSR's SubjectPublicKeyInfo, DER.
    public_key: Vec<u8>,
}

/// Parse a PEM CSR with x509-parser and check it against `role`: its key
/// type, its signature, its one CN, and every SAN (DNS names against the
/// role's domains, IP addresses against `allow_ip_sans`, anything else
/// refused).
fn parse_and_validate_csr(role: &PkiRole, csr_pem: &str) -> Result<CheckedCsr, PkiError> {
    use x509_parser::prelude::*;

    let invalid = |reason: String| PkiError::InvalidCsr { reason };

    let pem_block =
        ::pem::parse(csr_pem).map_err(|e| invalid(format!("PEM decode failed: {e}")))?;
    let (_, csr) = X509CertificationRequest::from_der(pem_block.contents())
        .map_err(|e| invalid(format!("DER parse failed: {e}")))?;

    // Before the signature, so that a key too small for ring to verify is
    // refused for its size.
    check_csr_key_type(
        role,
        &csr.certification_request_info.subject_pki,
        &csr.signature_algorithm.algorithm,
    )?;

    csr.verify_signature()
        .map_err(|e| invalid(format!("CSR signature verification failed: {e}")))?;

    // Exactly one CN, readable as a string. rcgen would keep the last of
    // several, and the subject would carry whatever string type the CSR used.
    let mut names = csr.certification_request_info.subject.iter_common_name();
    let common_name = match (names.next(), names.next()) {
        (Some(cn), None) => cn.as_str().map_err(|_| {
            invalid(
                "the CN must be a UTF8String, PrintableString, IA5String or NumericString".into(),
            )
        })?,
        (None, _) => return Err(invalid("the CSR has no CN; a certificate needs one".into())),
        (Some(_), Some(_)) => return Err(invalid("the CSR has more than one CN".into())),
    }
    .to_string();
    check_domain_allowed(role, &common_name)?;

    let mut subject_alt_names = Vec::new();
    for attr in csr.certification_request_info.attributes().iter() {
        if let ParsedCriAttribute::ExtensionRequest(extensions) = attr.parsed_attribute() {
            for ext in extensions.extensions.iter() {
                if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                    for name in san.general_names.iter() {
                        match name {
                            GeneralName::DNSName(dns) => {
                                check_domain_allowed(role, dns)?;
                                subject_alt_names.push(SanType::DnsName(
                                    (*dns)
                                        .try_into()
                                        .map_err(|_| invalid(format!("invalid DNS SAN {dns:?}")))?,
                                ));
                            }
                            GeneralName::IPAddress(_) if !role.allow_ip_sans => {
                                return Err(PkiError::RoleConstraintViolated {
                                    reason: "role does not allow IP SANs".into(),
                                });
                            }
                            GeneralName::IPAddress(octets) => {
                                let ip = <[u8; 4]>::try_from(*octets)
                                    .map(std::net::IpAddr::from)
                                    .or_else(|_| {
                                        <[u8; 16]>::try_from(*octets).map(std::net::IpAddr::from)
                                    })
                                    .map_err(|_| {
                                        invalid("an IP SAN is neither 4 nor 16 bytes".into())
                                    })?;
                                subject_alt_names.push(SanType::IpAddress(ip));
                            }
                            // A role constrains DNS names and IP addresses
                            // only; anything else (URI, email, …) is refused.
                            other => {
                                return Err(PkiError::RoleConstraintViolated {
                                    reason: format!(
                                        "role allows only DNS and IP SANs, not {other}"
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(CheckedCsr {
        common_name,
        subject_alt_names,
        public_key: csr.certification_request_info.subject_pki.raw.to_vec(),
    })
}

/// Refuse a CSR whose public key is not of the role's key type, or is not
/// signed the way that key type signs. The SPKI's OIDs alone prove nothing:
/// the signature is checked with whatever verifier the CSR's signature OID
/// names. So an `ecdsa-p256` role takes a valid P-256 point signed with
/// ECDSA, and an RSA role (only stored ones exist; see `KeyType`) an RSA key
/// of at least its size signed with RSA PKCS#1.
fn check_csr_key_type(
    role: &PkiRole,
    spki: &x509_parser::x509::SubjectPublicKeyInfo,
    signature_algorithm: &x509_parser::oid_registry::Oid,
) -> Result<(), PkiError> {
    use x509_parser::oid_registry::*;
    use x509_parser::public_key::PublicKey;

    let ecdsa = [
        OID_SIG_ECDSA_WITH_SHA256,
        OID_SIG_ECDSA_WITH_SHA384,
        OID_SIG_ECDSA_WITH_SHA512,
    ];
    let rsa = [
        OID_PKCS1_SHA256WITHRSA,
        OID_PKCS1_SHA384WITHRSA,
        OID_PKCS1_SHA512WITHRSA,
    ];
    let allowed = match (&role.key_type, spki.parsed()) {
        (KeyType::EcdsaP256, Ok(PublicKey::EC(point))) => {
            ecdsa.iter().any(|o| o == signature_algorithm)
                && spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .is_some_and(|p| p.as_oid().is_ok_and(|curve| curve == OID_EC_P256))
                && p256::PublicKey::from_sec1_bytes(point.data()).is_ok()
        }
        (KeyType::Rsa2048 | KeyType::Rsa4096, Ok(PublicKey::RSA(key))) => {
            let bits = if role.key_type == KeyType::Rsa2048 {
                2048
            } else {
                4096
            };
            rsa.iter().any(|o| o == signature_algorithm) && key.key_size() >= bits
        }
        _ => false,
    };
    if !allowed {
        return Err(PkiError::RoleConstraintViolated {
            reason: format!("role requires a {} key", role.key_type),
        });
    }
    Ok(())
}

/// Check whether `name` satisfies the domain policy encoded in `role`.
///
/// A name is accepted if any of the following holds for at least one entry in
/// `role.allowed_domains`:
///
/// - `allow_bare_domains` is true and `name` exactly matches the entry.
/// - `allow_subdomains` is true and `name` ends with `".<entry>"`.
///
/// Returns `PkiError::RoleConstraintViolated` if no rule matches, and a
/// validation error (400) if `name` is not a hostname at all.
fn check_domain_allowed(role: &PkiRole, name: &str) -> Result<(), PkiError> {
    check_hostname(name)?;

    // Normalise to lowercase for case-insensitive matching.
    let name_lc = name.to_lowercase();

    for allowed in &role.allowed_domains {
        let allowed_lc = allowed.to_lowercase();

        // Bare-domain match.
        if role.allow_bare_domains && name_lc == allowed_lc {
            return Ok(());
        }

        // Subdomain match: name must end with ".<allowed>".
        if role.allow_subdomains && name_lc.ends_with(&format!(".{}", allowed_lc)) {
            return Ok(());
        }

        // Wildcard leaf: "*.example.com" in the role allows "foo.example.com".
        if allowed_lc.starts_with("*.") {
            let suffix = &allowed_lc[1..]; // ".example.com"
            if name_lc.ends_with(suffix) && !name_lc[..name_lc.len() - suffix.len()].contains('.') {
                return Ok(());
            }
        }
    }

    Err(PkiError::RoleConstraintViolated {
        reason: format!(
            "name '{}' is not permitted by the role's allowed_domains policy",
            name
        ),
    })
}

/// Refuse a name that is not a hostname, much as Vault's `enforce_hostnames`
/// does (but stricter: no trailing dot): ASCII letter, digit and hyphen
/// labels of 1 to 63 characters, none starting or ending with a hyphen, 253
/// characters at most in all. Only the first label may be `*`, and then two
/// labels must follow it (`*.example.com`, not `*.com`). An internationalised
/// name must come as punycode.
fn check_hostname(name: &str) -> Result<(), PkiError> {
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let labels: Vec<&str> = name.split('.').collect();
    let (first, rest) = labels
        .split_first()
        .expect("split yields one label at least");
    let first_ok = if *first == "*" {
        rest.len() >= 2
    } else {
        label_ok(first)
    };
    if name.len() > 253 || !first_ok || !rest.iter().all(|l| label_ok(l)) {
        return Err(PkiError::invalid(
            "name",
            format!("{name:?} is not a valid hostname"),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Time conversion helper
// ---------------------------------------------------------------------------

/// Convert a `chrono::DateTime<Utc>` to the `time::OffsetDateTime` that rcgen requires.
fn rcgen_time(dt: DateTime<Utc>) -> OffsetDateTime {
    let ts = dt.timestamp();
    OffsetDateTime::from_unix_timestamp(ts)
        .expect("timestamp from chrono::Utc::now() must be valid")
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{KeyType, KeyUsage, PkiRole};
    use chrono::Utc;

    fn test_role(
        allowed_domains: Vec<&str>,
        allow_subdomains: bool,
        allow_bare_domains: bool,
    ) -> PkiRole {
        PkiRole {
            tenant_id: "test-tenant".into(),
            name: "test".into(),
            allowed_domains: allowed_domains.into_iter().map(String::from).collect(),
            allow_subdomains,
            allow_bare_domains,
            max_ttl_seconds: 86400,
            key_type: KeyType::EcdsaP256,
            key_usages: vec![KeyUsage::ServerAuth],
            allow_ip_sans: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    // ---- CA generation -------------------------------------------------------

    #[test]
    fn generate_ca_ecdsa_p256_roundtrip() {
        let output = generate_ca("Test CA", 3600, &KeyType::EcdsaP256).unwrap();
        assert!(!output.cert_pem.is_empty());
        assert!(!output.key_pem.is_empty());
        assert_eq!(output.serial.len(), 16); // 8 bytes → 16 hex chars
    }

    /// RSA key generation via rcgen requires the `aws_lc_rs` backend; the
    /// default `ring` backend does not support it.  This test is ignored unless
    /// the crate is compiled with `--features aws_lc_rs`.
    #[test]
    #[ignore = "RSA generation requires rcgen aws_lc_rs feature; ring backend supports ECDSA only"]
    fn generate_ca_rsa2048_roundtrip() {
        let output = generate_ca("RSA CA", 3600, &KeyType::Rsa2048).unwrap();
        assert!(!output.cert_pem.is_empty());
    }

    // ---- Leaf issuance -------------------------------------------------------

    fn setup_ca() -> (String, Zeroizing<String>) {
        let ca = generate_ca("Issuer CA", 3600 * 24 * 365, &KeyType::EcdsaP256).unwrap();
        (ca.cert_pem, ca.key_pem)
    }

    #[test]
    fn issue_leaf_basic_roundtrip() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, true);

        let out = issue_leaf(&ca_cert, &ca_key, &role, "api.example.com", &[], &[], 3600).unwrap();

        assert!(!out.cert_pem.is_empty());
        assert!(!out.private_key_pem.is_empty());
        assert_eq!(out.ca_chain_pem, ca_cert);
        assert!(!out.serial.is_empty());
        // Expiry should be roughly now + 3600 s.
        assert!(out.not_after > Utc::now());
    }

    #[test]
    fn issue_leaf_ttl_capped_to_role_max() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, true);

        // Request a TTL longer than role maximum; it should be silently capped.
        let out = issue_leaf(
            &ca_cert,
            &ca_key,
            &role,
            "api.example.com",
            &[],
            &[],
            9999999,
        )
        .unwrap();

        let expected_max = Utc::now() + chrono::Duration::seconds(role.max_ttl_seconds + 5);
        assert!(
            out.not_after < expected_max,
            "TTL must be capped to role max"
        );
    }

    #[test]
    fn issue_leaf_rejects_unlisted_domain() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], false, true);

        let result = issue_leaf(
            &ca_cert,
            &ca_key,
            &role,
            "evil.attacker.com",
            &[],
            &[],
            3600,
        );

        assert!(
            matches!(result, Err(PkiError::RoleConstraintViolated { .. })),
            "unlisted domain must be rejected"
        );
    }

    #[test]
    fn issue_leaf_subdomain_allowed_when_flag_set() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, false);

        let out = issue_leaf(&ca_cert, &ca_key, &role, "sub.example.com", &[], &[], 3600).unwrap();
        assert!(!out.cert_pem.is_empty());
    }

    #[test]
    fn issue_leaf_bare_domain_rejected_when_flag_unset() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, false);

        let result = issue_leaf(&ca_cert, &ca_key, &role, "example.com", &[], &[], 3600);

        assert!(
            matches!(result, Err(PkiError::RoleConstraintViolated { .. })),
            "bare domain must be rejected when allow_bare_domains is false"
        );
    }

    #[test]
    fn issue_leaf_ip_san_rejected_by_role() {
        let (ca_cert, ca_key) = setup_ca();
        let mut role = test_role(vec!["example.com"], true, true);
        role.allow_ip_sans = false;

        let ip: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let result = issue_leaf(
            &ca_cert,
            &ca_key,
            &role,
            "api.example.com",
            &[],
            &[ip],
            3600,
        );

        assert!(
            matches!(result, Err(PkiError::RoleConstraintViolated { .. })),
            "IP SAN must be rejected when allow_ip_sans is false"
        );
    }

    #[test]
    fn issue_leaf_ip_san_allowed_when_flag_set() {
        let (ca_cert, ca_key) = setup_ca();
        let mut role = test_role(vec!["example.com"], true, true);
        role.allow_ip_sans = true;

        let ip: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let out = issue_leaf(
            &ca_cert,
            &ca_key,
            &role,
            "api.example.com",
            &[],
            &[ip],
            3600,
        )
        .unwrap();
        assert!(!out.cert_pem.is_empty());
    }

    // ---- CRL -----------------------------------------------------------------

    #[test]
    fn build_crl_empty_revocation_list() {
        let (ca_cert, ca_key) = setup_ca();
        let crl_pem = build_crl_pem(&ca_cert, &ca_key, &[], Utc::now()).unwrap();
        assert!(crl_pem.contains("BEGIN X509 CRL"));
    }

    /// RFC 5280 5.2.3: the CRL number increases with each CRL. It is the
    /// CRL's time in unix microseconds (thisUpdate is the same second),
    /// never the constant 1.
    #[test]
    fn crl_number_is_its_time_in_unix_microseconds() {
        let (ca_cert, ca_key) = setup_ca();
        let now = Utc::now();
        let pem = build_crl_pem(&ca_cert, &ca_key, &[], now).unwrap();
        let der = ::pem::parse(&pem).unwrap();
        let (_, crl) = x509_parser::parse_x509_crl(der.contents()).unwrap();

        assert_eq!(crl.last_update().timestamp(), now.timestamp());
        assert_eq!(
            crl.crl_number(),
            Some(&x509_parser::num_bigint::BigUint::from(
                now.timestamp_micros() as u64
            ))
        );
    }

    #[test]
    fn build_crl_with_revoked_cert() {
        let (ca_cert, ca_key) = setup_ca();
        let serial = generate_serial();
        let revoked_at = Utc::now();
        let crl_pem = build_crl_pem(
            &ca_cert,
            &ca_key,
            &[(serial.clone(), revoked_at)],
            Utc::now(),
        )
        .unwrap();
        assert!(crl_pem.contains("BEGIN X509 CRL"));
    }

    // ---- CSR signing ---------------------------------------------------------

    #[test]
    fn sign_csr_roundtrip() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, true);

        // Generate a CSR using rcgen.
        let csr_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut csr_params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "api.example.com");
        csr_params.distinguished_name = dn;
        csr_params.subject_alt_names =
            vec![SanType::DnsName("api.example.com".try_into().unwrap())];
        let csr_pem = csr_params
            .serialize_request(&csr_key)
            .unwrap()
            .pem()
            .unwrap();

        let out = sign_csr(&ca_cert, &ca_key, &role, &csr_pem, 3600).unwrap();
        assert!(!out.cert_pem.is_empty());
        assert!(!out.serial.is_empty());
    }

    /// CSRs for CN=api.example.com that claim a P-256 key (made by hand or
    /// with openssl; no keys kept). `WRONG_KEY_CSR` is signed by another
    /// key, and `GARBAGE_SIG_CSR` has one byte of its signature changed.
    /// `ED_IN_P256_CSR` holds an Ed25519 key, signed with Ed25519, and
    /// `RSA_IN_P256_CSR` an RSA key, signed with RSA. `P256_RSA_SIG_CSR` is
    /// a valid P-256 CSR whose signature is labelled sha256WithRSA.
    const WRONG_KEY_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIHTMHwCAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0C\n\
AQYIKoZIzj0DAQcDQgAEjn+ULKPS1ar3sBVVFKe2KlT9wKSkIpqld89LAS62F82X\n\
ujMxvGOR2zkNd4WHT2jeyhVACWukMMNhPLK2l4eZaaAAMAoGCCqGSM49BAMCA0cA\n\
MEQCIDj8mthYcGnk9vZ3YFvHjEFFzOKgM+vlUbLkNrIDo2NOAiBtFUsqeM9avViL\n\
iwPTn1EmQsqoqtEsuO+Aa6G/OHAG/A==\n\
-----END CERTIFICATE REQUEST-----\n";
    const GARBAGE_SIG_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIHUMHwCAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0C\n\
AQYIKoZIzj0DAQcDQgAEjn+ULKPS1ar3sBVVFKe2KlT9wKSkIpqld89LAS62F82X\n\
ujMxvGOR2zkNd4WHT2jeyhVACWukMMNhPLK2l4eZaaAAMAoGCCqGSM49BAMCA0gA\n\
MEUCIDs/PK35u2hER5WHoUKPvwVOP5j7qedtuwN22iN5aUaRAiEA+QC33pUQ8/8U\n\
1NCAK8kOOCNJeUq4kV6J9o/3XUIJ7r8=\n\
-----END CERTIFICATE REQUEST-----\n";
    const ED_IN_P256_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIGnMFsCAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMDgwEwYHKoZIzj0C\n\
AQYIKoZIzj0DAQcDIQAifRkSlHGSAQKpT7IjxtAj8x6okzcnEAm13aJhPWlWmqAA\n\
MAUGAytlcANBAJSv2obEAFm8mwCqRT95RkXnRjzm4YmKF2BwCQOcpXBJAVBVCL+B\n\
yHpzGmHTBYCgIJL0mJWz9VpHTt4HoQ5/3A0=\n\
-----END CERTIFICATE REQUEST-----\n";
    const RSA_IN_P256_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIICZTCCAU0CAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMIIBKDATBgcq\n\
hkjOPQIBBggqhkjOPQMBBwOCAQ8AMIIBCgKCAQEApGLIfQ/r4ND+8xx1YOPjFgTb\n\
7q/kXJxI8jaDFgSbKU3uRDYWmeWCzigd2ePKArNMz9X4gItBrPUBEnzMBPf4LNe0\n\
FInHA4LhYZt4i3ZZ0LykjlEwb748ONjiKTHXwq39IEsXglibnwtQmLrjar3lH61H\n\
+ZHo7lC43SIWm44M1dJW9XnOCKFSUFmGkZTmy9LM2cyseN7Kd/gnxN7JXnvxDwZA\n\
AYd8lsvRkXsyWz4PiVnlSjv8AL0x0Z/IPg9/e+4tuBHT6AbhmNq7hNWQ4tQ5AgLX\n\
7kX+vV/RIa2Su6JsPUj3rnYTIrFCqP0IOHYgqUi1M4XsDZaPh0xVryhXoTqwgwID\n\
AQABoAAwDQYJKoZIhvcNAQELBQADggEBADoIvoIn8FMyJg4ZduzIG+qiXvwoZu0N\n\
6H86nMe7pkr3qqXNGl6/YH4HHa2i0IBYqaNHCn4cCOCEzBh8SgcmIqNe9svN93QG\n\
HWVPZtE1bYqpT+F9Si0FlK77L3TVjEwSeW+wEumbs/5tYOfLue5Veq+Mqr1UZuaP\n\
MCzLkyrcDsnMmSMyAVdGTZYq1tKHr5bMpDiLROAYQMN5TRB7x0QtQhQUZLxOB4b/\n\
uGPGDlrT9vhyOatP5VQe6LeDzlgfRoS7kBP5MMcKoQ5SGZwheetk4mcHw7eGizBe\n\
XpedyGMyi/z4ZucRlNvJlnSElo8DUz7EuCkxQEVYleT9ZkMSRjGYZg8=\n\
-----END CERTIFICATE REQUEST-----\n";
    const P256_RSA_SIG_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIHXMHwCAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0C\n\
AQYIKoZIzj0DAQcDQgAEjn+ULKPS1ar3sBVVFKe2KlT9wKSkIpqld89LAS62F82X\n\
ujMxvGOR2zkNd4WHT2jeyhVACWukMMNhPLK2l4eZaaAAMA0GCSqGSIb3DQEBCwUA\n\
A0gAMEUCIDs/PK35u2hER5WHoUKPvwVOP5j7qedtuwN22iN5aUaRAiEA+QC33pUQ\n\
8/8U1NCAK8kOOCNJeUq4kV6J9o/3XEIJ7r8=\n\
-----END CERTIFICATE REQUEST-----\n";
    /// A valid P-256 CSR with one byte of its point changed (off the curve),
    /// and one with its curve labelled prime239v1 (signatures left as they were).
    const P256_BAD_POINT_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIHUMHwCAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0C\n\
AQYIKoZIzj0DAQcDQgAEjn+ULKPS1QD3sBVVFKe2KlT9wKSkIpqld89LAS62F82X\n\
ujMxvGOR2zkNd4WHT2jeyhVACWukMMNhPLK2l4eZaaAAMAoGCCqGSM49BAMCA0gA\n\
MEUCIDs/PK35u2hER5WHoUKPvwVOP5j7qedtuwN22iN5aUaRAiEA+QC33pUQ8/8U\n\
1NCAK8kOOCNJeUq4kV6J9o/3XEIJ7r8=\n\
-----END CERTIFICATE REQUEST-----\n";
    const P256_OTHER_CURVE_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIHUMHwCAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0C\n\
AQYIKoZIzj0DAQQDQgAEjn+ULKPS1ar3sBVVFKe2KlT9wKSkIpqld89LAS62F82X\n\
ujMxvGOR2zkNd4WHT2jeyhVACWukMMNhPLK2l4eZaaAAMAoGCCqGSM49BAMCA0gA\n\
MEUCIDs/PK35u2hER5WHoUKPvwVOP5j7qedtuwN22iN5aUaRAiEA+QC33pUQ8/8U\n\
1NCAK8kOOCNJeUq4kV6J9o/3XEIJ7r8=\n\
-----END CERTIFICATE REQUEST-----\n";
    /// `RSA_2048_CSR` with its signature labelled ecdsa-with-SHA256.
    const RSA_ECDSA_SIG_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIICiTCCAXQCAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMIIBIjANBgkq\n\
hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtynEGx6h6NniyvZYlRkKVMxVHU7+aGax\n\
VquStMVtJC46TgTniYtjVaCxv5c3vXqZgxCnQ40IW8fz6ccUdipAxQyEsht/Rvjq\n\
4TxdvFiBsAdZUzXHd59TO5iGBoTORuhzAll66SodmzMm37dm8BqaO8m5uvBA10Xs\n\
jOZkpq3emsN3zIi0ubJoZy00wksQa52Zh8pwuueNzbo8WK102UH7zeNYpUvCQKYs\n\
BoJf/x0e6nmDKzgtqkiGthMaAbqiVYBjuK3kBRpdMG/c6iGgSJZ4CX21sp/1d8D/\n\
LDkHOw1XLjU4sNEGrYTuqjLlwgifwAAJF6AkgafIsb26DA/VI28kawIDAQABoC0w\n\
KwYJKoZIhvcNAQkOMR4wHDAaBgNVHREEEzARgg9hcGkuZXhhbXBsZS5jb20wCgYI\n\
KoZIzj0EAwIDggEBABnUU96+arbs0XENQ+0xGLda5A8OXR3PgVAP2yQbt9pqE4dT\n\
MhTTxXdQR/izCq3xD7l0J9OhiuE3mLHEqHguJWGvfq1o/QsrZcK4WTRNCaeU1aSp\n\
gBjKUbnoK7k5KPh0sC+PgMxi1zXGhSlWBb8lVNHAfaZZpMfPZuoc5eUUOiRbow9z\n\
33IlVjJmlejzbi0jZddAPkBsv7g8VQbIcYzFFJq/+eRUSmq6JE0KJMbn/uNzlEoQ\n\
3uYNUqBiuTPEn+q+Hvs5Gei057KG17RkANk6YVtfgcRUZ0BtbwA3uIkLMPVq9JYx\n\
pq83smOCF/cFOpZzbF9hmHph/g0hjeFaPH8SO3c=\n\
-----END CERTIFICATE REQUEST-----\n";

    /// A CSR for CN=api.example.com with a P-256 key, signed with
    /// ecdsa-with-SHA384 (made with `openssl req -sha384`; the key was discarded).
    const P256_SHA384_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIIBAjCBqQIBADAaMRgwFgYDVQQDDA9hcGkuZXhhbXBsZS5jb20wWTATBgcqhkjO\n\
PQIBBggqhkjOPQMBBwNCAATUy88jFUhSxu+DlEs8YsLRTbBioljn0b+FJyiqTQw6\n\
09Z7fjKPau7T0oZMd8v0JA+6yptjwL4fXP+JJNcQXFtqoC0wKwYJKoZIhvcNAQkO\n\
MR4wHDAaBgNVHREEEzARgg9hcGkuZXhhbXBsZS5jb20wCgYIKoZIzj0EAwMDSAAw\n\
RQIgDJgtgKRMtbHzGV9mYKPUl4SWTw4HzK1SAcms80V+kjMCIQDH9hUFLjNYcDM7\n\
X2QmzUCpHu8e75IZ1v+7J//BielQsA==\n\
-----END CERTIFICATE REQUEST-----\n";

    /// A CSR for CN=api.example.com with a 2048-bit RSA key (made with
    /// openssl; the key was discarded). ring cannot generate RSA keys.
    const RSA_2048_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIICjDCCAXQCAQAwGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMIIBIjANBgkq\n\
hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtynEGx6h6NniyvZYlRkKVMxVHU7+aGax\n\
VquStMVtJC46TgTniYtjVaCxv5c3vXqZgxCnQ40IW8fz6ccUdipAxQyEsht/Rvjq\n\
4TxdvFiBsAdZUzXHd59TO5iGBoTORuhzAll66SodmzMm37dm8BqaO8m5uvBA10Xs\n\
jOZkpq3emsN3zIi0ubJoZy00wksQa52Zh8pwuueNzbo8WK102UH7zeNYpUvCQKYs\n\
BoJf/x0e6nmDKzgtqkiGthMaAbqiVYBjuK3kBRpdMG/c6iGgSJZ4CX21sp/1d8D/\n\
LDkHOw1XLjU4sNEGrYTuqjLlwgifwAAJF6AkgafIsb26DA/VI28kawIDAQABoC0w\n\
KwYJKoZIhvcNAQkOMR4wHDAaBgNVHREEEzARgg9hcGkuZXhhbXBsZS5jb20wDQYJ\n\
KoZIhvcNAQELBQADggEBABnUU96+arbs0XENQ+0xGLda5A8OXR3PgVAP2yQbt9pq\n\
E4dTMhTTxXdQR/izCq3xD7l0J9OhiuE3mLHEqHguJWGvfq1o/QsrZcK4WTRNCaeU\n\
1aSpgBjKUbnoK7k5KPh0sC+PgMxi1zXGhSlWBb8lVNHAfaZZpMfPZuoc5eUUOiRb\n\
ow9z33IlVjJmlejzbi0jZddAPkBsv7g8VQbIcYzFFJq/+eRUSmq6JE0KJMbn/uNz\n\
lEoQ3uYNUqBiuTPEn+q+Hvs5Gei057KG17RkANk6YVtfgcRUZ0BtbwA3uIkLMPVq\n\
9JYxpq83smOCF/cFOpZzbF9hmHph/g0hjeFaPH8SO3c=\n\
-----END CERTIFICATE REQUEST-----\n";

    /// As `RSA_2048_CSR`, with a 1024-bit key.
    const RSA_1024_CSR: &str = "\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIIBhjCB8AIBADAaMRgwFgYDVQQDDA9hcGkuZXhhbXBsZS5jb20wgZ8wDQYJKoZI\n\
hvcNAQEBBQADgY0AMIGJAoGBANsJQthq4jqa0yNwS8gdW4iDj5xeHuiFwiqp1Q9K\n\
QCFq4S81ggkK8v9aOtarx0gMDSnJpJNeb9xcvA6kkM7it1UVjuOY51ZtF3W038Rf\n\
MKSz/GH6aFuGThZpKgM2WSCxLr2JvWDWPw9FlyCID+Pkjs05Z0n4LK9/sfCMsFTI\n\
mpJzAgMBAAGgLTArBgkqhkiG9w0BCQ4xHjAcMBoGA1UdEQQTMBGCD2FwaS5leGFt\n\
cGxlLmNvbTANBgkqhkiG9w0BAQsFAAOBgQB1QINYZYvAZAXo5ZjQbl6JDC5u4WH7\n\
BUKpANJPpNXbVLdoklsRrqFvLmjmo8M89LVVwd9ckVf+13EIa3wuobpPEU4yQLjM\n\
aK0tlEbuxU5bmbcIC4jhTrAlP3ORlRykp5XxBPRC17TKP0+tair5t27y4yKv0p3o\n\
pPuEiSYgcsfKYQ==\n\
-----END CERTIFICATE REQUEST-----\n";

    /// A CSR for CN=api.example.com and the same DNS SAN, adjusted by `edit`.
    fn csr_with(
        alg: &'static rcgen::SignatureAlgorithm,
        edit: impl FnOnce(&mut CertificateParams),
    ) -> String {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "api.example.com");
        params.distinguished_name = dn;
        params.subject_alt_names = vec![SanType::DnsName("api.example.com".try_into().unwrap())];
        edit(&mut params);
        let key = KeyPair::generate_for(alg).unwrap();
        params.serialize_request(&key).unwrap().pem().unwrap()
    }

    /// The role, not the CSR, decides what the certificate may be used for: a
    /// CSR asking for keyCertSign and anyExtendedKeyUsage gets neither.
    #[test]
    fn sign_csr_gives_the_role_usages_not_the_csr_ones() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, true); // server_auth
        let csr = csr_with(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
            p.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
            ];
            p.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::Any,
                ExtendedKeyUsagePurpose::CodeSigning,
            ];
        });

        let out = sign_csr(&ca_cert, &ca_key, &role, &csr, 3600).unwrap();
        let der = ::pem::parse(&out.cert_pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(der.contents()).unwrap();
        assert!(
            cert.key_usage().unwrap().is_none(),
            "the CSR's key usages must not be copied"
        );
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth, "{eku:?}");
        assert!(!eku.any && !eku.code_signing, "{eku:?}");
    }

    /// A CSR must carry a key of the role's type. Stored RSA roles take RSA
    /// keys of at least their size.
    #[test]
    fn sign_csr_refuses_a_key_type_the_role_does_not_allow() {
        let (ca_cert, ca_key) = setup_ca();
        let sign = |role: &PkiRole, csr: &str| sign_csr(&ca_cert, &ca_key, role, csr, 3600);
        let refused = |r: Result<SignCsrOutput, PkiError>| {
            matches!(r, Err(PkiError::RoleConstraintViolated { .. }))
        };
        let p256 = csr_with(&rcgen::PKCS_ECDSA_P256_SHA256, |_| {});
        let mut role = test_role(vec!["example.com"], true, true);

        assert!(sign(&role, &p256).is_ok());
        for alg in [&rcgen::PKCS_ECDSA_P384_SHA384, &rcgen::PKCS_ED25519] {
            assert!(refused(sign(&role, &csr_with(alg, |_| {}))), "{alg:?}");
        }
        assert!(refused(sign(&role, RSA_2048_CSR)));

        role.key_type = KeyType::Rsa2048;
        assert!(sign(&role, RSA_2048_CSR).is_ok());
        assert!(refused(sign(&role, RSA_1024_CSR)));
        assert!(refused(sign(&role, &p256)));

        role.key_type = KeyType::Rsa4096;
        assert!(refused(sign(&role, RSA_2048_CSR)));
    }

    /// A CSR's signature must verify with its own key: proof that the
    /// caller holds the private key.
    #[test]
    fn sign_csr_requires_proof_of_possession() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, true);
        for (what, csr) in [
            ("signed by another key", WRONG_KEY_CSR),
            ("a corrupted signature", GARBAGE_SIG_CSR),
        ] {
            assert!(
                matches!(
                    sign_csr(&ca_cert, &ca_key, &role, csr, 3600),
                    Err(PkiError::InvalidCsr { .. })
                ),
                "{what}"
            );
        }
    }

    /// A key is what the role asks for only if it is one, and is signed that
    /// way: the SPKI's OIDs alone do not make an Ed25519 or RSA key a P-256
    /// one, and the CSR's signature algorithm must be the key type's. Each is
    /// refused for its key, before (and whatever) its signature.
    #[test]
    fn sign_csr_refuses_a_key_that_is_not_what_its_oids_say() {
        let (ca_cert, ca_key) = setup_ca();
        let mut role = test_role(vec!["example.com"], true, true);
        let refused = |role: &PkiRole, csr: &str| {
            matches!(
                sign_csr(&ca_cert, &ca_key, role, csr, 3600),
                Err(PkiError::RoleConstraintViolated { .. })
            )
        };
        assert!(refused(&role, ED_IN_P256_CSR), "Ed25519 key");
        assert!(refused(&role, RSA_IN_P256_CSR), "RSA key");
        assert!(refused(&role, P256_RSA_SIG_CSR), "RSA signature");
        assert!(refused(&role, P256_BAD_POINT_CSR), "a point off the curve");
        assert!(refused(&role, P256_OTHER_CURVE_CSR), "another curve");
        role.key_type = KeyType::Rsa2048;
        assert!(refused(&role, RSA_ECDSA_SIG_CSR), "ECDSA signature");
    }

    /// A role constrains DNS names and IP addresses; other SANs it cannot
    /// check are refused rather than copied into the certificate.
    #[test]
    fn sign_csr_refuses_sans_the_role_cannot_check() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, true);
        for san in [
            SanType::URI("spiffe://example.com/admin".try_into().unwrap()),
            SanType::Rfc822Name("root@example.com".try_into().unwrap()),
        ] {
            let csr = csr_with(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
                p.subject_alt_names.push(san)
            });
            assert!(matches!(
                sign_csr(&ca_cert, &ca_key, &role, &csr, 3600),
                Err(PkiError::RoleConstraintViolated { .. })
            ));
        }
    }

    fn parse_cert(cert_pem: &str) -> Vec<u8> {
        ::pem::parse(cert_pem).unwrap().into_contents()
    }

    /// The CSR's one CN and its DNS SANs must be allowed by the role, and the
    /// CN must be readable. The CN is what the subject carries, alone.
    #[test]
    fn sign_csr_takes_one_allowed_cn_and_nothing_else_of_the_subject() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, true);
        let sign = |csr: String| sign_csr(&ca_cert, &ca_key, &role, &csr, 3600);
        let p256 = &rcgen::PKCS_ECDSA_P256_SHA256;

        let cn = |name: &str| {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, name);
            dn
        };
        // rcgen keeps one value per attribute type; a custom type with the
        // CN OID adds a second CN.
        let mut two_cns = cn("api.example.com");
        two_cns.push(DnType::CustomDnType(vec![2, 5, 4, 3]), "evil.attacker.com");
        let mut bmp = DistinguishedName::new();
        bmp.push(
            DnType::CommonName,
            rcgen::DnValue::BmpString("postgres".try_into().unwrap()),
        );

        assert!(matches!(
            sign(csr_with(p256, |p| p.distinguished_name = cn("evil.attacker.com"))),
            Err(PkiError::RoleConstraintViolated { .. })
        ));
        assert!(matches!(
            sign(csr_with(p256, |p| p.subject_alt_names.push(
                SanType::DnsName("evil.attacker.com".try_into().unwrap())
            ))),
            Err(PkiError::RoleConstraintViolated { .. })
        ));
        for (what, dn) in [
            ("two CNs", two_cns),
            ("a BMPString CN", bmp),
            ("no CN", DistinguishedName::new()),
        ] {
            assert!(
                matches!(
                    sign(csr_with(p256, |p| p.distinguished_name = dn)),
                    Err(PkiError::InvalidCsr { .. })
                ),
                "{what}"
            );
        }

        let out = sign(csr_with(p256, |p| {
            p.distinguished_name
                .push(DnType::OrganizationName, "system:masters");
        }))
        .unwrap();
        assert_eq!(out.common_name, "api.example.com");
        let der = parse_cert(&out.cert_pem);
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let subject: Vec<_> = cert.subject().iter_attributes().collect();
        assert_eq!(subject.len(), 1, "{}", cert.subject());
        assert_eq!(
            cert.subject().iter_common_name().next().unwrap().as_str(),
            Ok("api.example.com")
        );
    }

    /// An IP SAN, v4 or v6, is refused unless the role allows IP SANs, and
    /// then it is signed into the certificate.
    #[test]
    fn sign_csr_takes_an_ip_san_only_if_the_role_allows_it() {
        let (ca_cert, ca_key) = setup_ca();
        for ip in ["10.0.0.1", "2001:db8::1"] {
            let mut role = test_role(vec!["example.com"], true, true);
            let ip: std::net::IpAddr = ip.parse().unwrap();
            let csr = csr_with(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
                p.subject_alt_names.push(SanType::IpAddress(ip))
            });
            assert!(matches!(
                sign_csr(&ca_cert, &ca_key, &role, &csr, 3600),
                Err(PkiError::RoleConstraintViolated { .. })
            ));

            role.allow_ip_sans = true;
            let out = sign_csr(&ca_cert, &ca_key, &role, &csr, 3600).unwrap();
            let der = parse_cert(&out.cert_pem);
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            let sans = cert.subject_alternative_name().unwrap().unwrap().value;
            let octets = match ip {
                std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            assert!(
                sans.general_names
                    .contains(&x509_parser::extensions::GeneralName::IPAddress(&octets)),
                "{ip}: {sans:?}"
            );
        }
    }

    /// Of a CSR, only the public key is taken, as it is: not the algorithm
    /// the CSR was signed with, nor the extensions it requests.
    #[test]
    fn sign_csr_takes_only_the_public_key_of_the_csr() {
        use x509_parser::prelude::FromDer;
        let (ca_cert, ca_key) = setup_ca();
        let ca_der = parse_cert(&ca_cert);
        let (_, ca) = x509_parser::parse_x509_certificate(&ca_der).unwrap();
        let role = test_role(vec!["example.com"], true, true); // server_auth

        // A P-256 key in a CSR signed with SHA-384: the certificate's key is
        // still P-256, byte for byte.
        let out = sign_csr(&ca_cert, &ca_key, &role, P256_SHA384_CSR, 3600).unwrap();
        let der = parse_cert(&out.cert_pem);
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let csr_der = ::pem::parse(P256_SHA384_CSR).unwrap().into_contents();
        let (_, csr) =
            x509_parser::certification_request::X509CertificationRequest::from_der(&csr_der)
                .unwrap();
        assert_eq!(
            cert.public_key().raw,
            csr.certification_request_info.subject_pki.raw
        );
        cert.verify_signature(Some(ca.public_key())).unwrap();

        // A CSR asking to be a CA, or naming its own key identifier, is
        // signed as a leaf with the role's usages only.
        let ca_true = rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 19],
            vec![0x30, 0x03, 0x01, 0x01, 0xff],
        );
        let mut ski = vec![0x04, 0x14];
        ski.extend([0x5a; 20]);
        let ski = rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 14], ski);
        for (what, ext) in [("CA:TRUE", ca_true), ("a subjectKeyIdentifier", ski)] {
            let csr = csr_with(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
                p.custom_extensions = vec![ext]
            });
            let out = sign_csr(&ca_cert, &ca_key, &role, &csr, 3600)
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            let der = parse_cert(&out.cert_pem);
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            assert!(!cert.is_ca(), "{what}");
            assert!(cert.key_usage().unwrap().is_none(), "{what}");
            let eku = cert.extended_key_usage().unwrap().unwrap().value;
            assert!(eku.server_auth && !eku.client_auth && !eku.any, "{what}");
            let ski = cert
                .extensions()
                .iter()
                .find_map(|e| match e.parsed_extension() {
                    x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0),
                    _ => None,
                });
            assert_ne!(ski, Some(&[0x5a; 20][..]), "{what}");
        }
    }

    /// A role's key usages become the keyUsage extension, and its extended
    /// key usages the extendedKeyUsage one, from issue and from sign alike.
    /// The defaults are extended key usages only. No certificate is a CA.
    #[test]
    fn role_usages_reach_issued_and_signed_certificates() {
        let (ca_cert, ca_key) = setup_ca();
        let mut role = test_role(vec!["example.com"], true, true);
        let csr = csr_with(&rcgen::PKCS_ECDSA_P256_SHA256, |_| {});
        let both = |role: &PkiRole| {
            let issued = issue_leaf(&ca_cert, &ca_key, role, "api.example.com", &[], &[], 3600);
            let signed = sign_csr(&ca_cert, &ca_key, role, &csr, 3600);
            [issued.unwrap().cert_pem, signed.unwrap().cert_pem]
        };

        role.key_usages = KeyUsage::DEFAULTS.to_vec();
        for cert_pem in both(&role) {
            let der = parse_cert(&cert_pem);
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            assert!(!cert.is_ca());
            assert!(cert.key_usage().unwrap().is_none());
            let eku = cert.extended_key_usage().unwrap().unwrap().value;
            assert!(eku.server_auth && eku.client_auth, "{eku:?}");
        }

        role.key_usages
            .extend([KeyUsage::DigitalSignature, KeyUsage::KeyEncipherment]);
        for cert_pem in both(&role) {
            let der = parse_cert(&cert_pem);
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            assert!(!cert.is_ca());
            let ku = cert.key_usage().unwrap().unwrap().value;
            assert!(ku.digital_signature() && ku.key_encipherment(), "{ku}");
            assert!(!ku.key_cert_sign(), "{ku}");
            let eku = cert.extended_key_usage().unwrap().unwrap().value;
            assert!(eku.server_auth && eku.client_auth, "{eku:?}");
        }
    }

    // ---- Domain constraint helpers ------------------------------------------

    #[test]
    fn bare_domain_allowed_when_flag_set() {
        let role = test_role(vec!["example.com"], false, true);
        assert!(check_domain_allowed(&role, "example.com").is_ok());
    }

    #[test]
    fn subdomain_rejected_when_only_bare_domain_allowed() {
        let role = test_role(vec!["example.com"], false, true);
        assert!(check_domain_allowed(&role, "sub.example.com").is_err());
    }

    #[test]
    fn subdomain_allowed_when_flag_set() {
        let role = test_role(vec!["example.com"], true, false);
        assert!(check_domain_allowed(&role, "sub.example.com").is_ok());
        assert!(check_domain_allowed(&role, "deep.sub.example.com").is_ok());
    }

    #[test]
    fn unlisted_domain_always_rejected() {
        let role = test_role(vec!["example.com"], true, true);
        assert!(check_domain_allowed(&role, "attacker.com").is_err());
        assert!(check_domain_allowed(&role, "notexample.com").is_err());
    }

    /// A `*.example.com` entry allows exactly one label in front.
    #[test]
    fn a_wildcard_entry_allows_one_label() {
        let role = test_role(vec!["*.example.com"], false, false);
        assert!(check_domain_allowed(&role, "api.example.com").is_ok());
        assert!(check_domain_allowed(&role, "a.b.example.com").is_err());
    }

    /// Names that are not hostnames are refused (400) wherever a CN or DNS
    /// SAN is checked: issue and sign alike.
    #[test]
    fn names_that_are_not_hostnames_are_refused() {
        let (ca_cert, ca_key) = setup_ca();
        let role = test_role(vec!["example.com"], true, true);
        let not_a_hostname = |r: Result<(), PkiError>| {
            matches!(
                r,
                Err(PkiError::Vault(
                    wslvault_core::VaultError::ValidationError { .. }
                ))
            )
        };
        let long_label = format!("{}.example.com", "a".repeat(64));
        // 254 and 253 characters.
        let long_name = format!("{}ab.example.com", "abcdefghi.".repeat(24));
        for name in [
            "evil.com\0.example.com",
            "a b.example.com",
            ".example.com",
            "api..example.com",
            "api.example.com.",
            "-api.example.com",
            "api-.example.com",
            "ap_i.example.com",
            "bücher.example.com",
            "a.*.example.com",
            "*a.example.com",
            "*",
            "*.com",
            &long_label,
            &long_name,
        ] {
            assert!(
                not_a_hostname(check_domain_allowed(&role, name)),
                "{name:?}"
            );
            let as_cn = issue_leaf(&ca_cert, &ca_key, &role, name, &[], &[], 3600);
            assert!(not_a_hostname(as_cn.map(|_| ())), "{name:?} as CN");
            let san = [name.to_string()];
            let as_san = issue_leaf(&ca_cert, &ca_key, &role, "api.example.com", &san, &[], 3600);
            assert!(not_a_hostname(as_san.map(|_| ())), "{name:?} as SAN");
        }
        for name in ["evil.com\0.example.com", "a b.example.com", ".example.com"] {
            let cn = csr_with(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
                let mut dn = DistinguishedName::new();
                dn.push(DnType::CommonName, name);
                p.distinguished_name = dn;
            });
            let cn = sign_csr(&ca_cert, &ca_key, &role, &cn, 3600);
            assert!(not_a_hostname(cn.map(|_| ())), "{name:?} as CSR CN");
            let san = csr_with(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
                p.subject_alt_names
                    .push(SanType::DnsName(name.try_into().unwrap()))
            });
            let san = sign_csr(&ca_cert, &ca_key, &role, &san, 3600);
            assert!(not_a_hostname(san.map(|_| ())), "{name:?} as CSR SAN");
        }

        let longest_label = format!("{}.example.com", "a".repeat(63));
        let longest_name = format!("{}a.example.com", "abcdefghi.".repeat(24));
        for name in [
            "api.example.com",
            "API-2.Example.com",
            "*.example.com",
            "xn--bcher-kva.example.com",
            &longest_label,
            &longest_name,
        ] {
            assert!(check_domain_allowed(&role, name).is_ok(), "{name:?}");
        }
    }
}
