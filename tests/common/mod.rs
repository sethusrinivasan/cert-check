#![allow(dead_code)]
//! Minimal pure-Rust ASN.1 DER X.509 certificate builder for deterministic tests.
//! Supports ECDSA (P-256, P-384), Ed25519, synthetic RSA/DSA SPKIs, custom
//! validity windows, BasicConstraints, KeyUsage, ExtendedKeyUsage, SAN, SKI/AKI,
//! and real cryptographic signing via `ring` (including `d * G` weak keys).

use cert_check::crypto_audit::scalar_mult_base_uncompressed;
use ring::{
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
        ECDSA_P384_SHA384_ASN1_SIGNING,
    },
};
use sha2::{Digest, Sha256};

/// DER tag helpers.
pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut len_bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            len_bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        len_bytes.reverse();
        out.push(0x80 | (len_bytes.len() as u8));
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(content);
    out
}

pub fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|v| v.iter().copied()).collect();
    der_tlv(0x30, &body)
}

pub fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|v| v.iter().copied()).collect();
    der_tlv(0x31, &body)
}

pub fn der_int_bytes(be: &[u8]) -> Vec<u8> {
    let trimmed = match be.iter().position(|&b| b != 0) {
        Some(idx) => &be[idx..],
        None => &[0],
    };
    let mut content = Vec::new();
    if trimmed[0] & 0x80 != 0 {
        content.push(0x00);
    }
    content.extend_from_slice(trimmed);
    der_tlv(0x02, &content)
}

pub fn der_int_u64(v: u64) -> Vec<u8> {
    der_int_bytes(&v.to_be_bytes())
}

pub fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0x00]; // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub fn der_bit_string_unused(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = vec![unused_bits];
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

pub fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

pub fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut stack = Vec::new();
        let mut v = arc;
        stack.push((v & 0x7f) as u8);
        v >>= 7;
        while v > 0 {
            stack.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        stack.reverse();
        body.extend_from_slice(&stack);
    }
    der_tlv(0x06, &body)
}

pub fn der_utf8(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

pub fn der_generalized_time(s: &str) -> Vec<u8> {
    der_tlv(0x18, s.as_bytes())
}

pub fn der_name_cn(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[der_oid(&[2, 5, 4, 3]), der_utf8(cn)]);
    der_seq(&[der_set(&[atv])])
}

pub fn der_alg_id(oid: &[u32], params: Option<Vec<u8>>) -> Vec<u8> {
    match params {
        Some(p) => der_seq(&[der_oid(oid), p]),
        None => der_seq(&[der_oid(oid)]),
    }
}

pub fn spki_ec(curve_oid: &[u32], uncompressed_point: &[u8]) -> Vec<u8> {
    let alg = der_alg_id(&[1, 2, 840, 10045, 2, 1], Some(der_oid(curve_oid)));
    der_seq(&[alg, der_bit_string(uncompressed_point)])
}

pub fn spki_rsa(modulus_be: &[u8], exponent: u64) -> Vec<u8> {
    let alg = der_alg_id(&[1, 2, 840, 113549, 1, 1, 1], Some(der_null()));
    let rsa_pub = der_seq(&[der_int_bytes(modulus_be), der_int_u64(exponent)]);
    der_seq(&[alg, der_bit_string(&rsa_pub)])
}

pub fn spki_ed25519(raw_pub: &[u8]) -> Vec<u8> {
    let alg = der_alg_id(&[1, 3, 101, 112], None);
    der_seq(&[alg, der_bit_string(raw_pub)])
}

pub fn ext_basic_constraints(ca: bool, path_len: Option<u32>, critical: bool) -> Vec<u8> {
    let mut fields = Vec::new();
    if ca {
        fields.push(der_bool(true));
    }
    if let Some(len) = path_len {
        fields.push(der_int_u64(u64::from(len)));
    }
    let val = der_seq(&fields);
    let mut seq = vec![der_oid(&[2, 5, 29, 19])];
    if critical {
        seq.push(der_bool(true));
    }
    seq.push(der_octet_string(&val));
    der_seq(&seq)
}

pub fn ext_key_usage(flags: u16, critical: bool) -> Vec<u8> {
    // Bit positions in RFC 5280 KeyUsage are MSB-first in byte 0, then byte 1.
    let mut b0 = 0u8;
    let mut b1 = 0u8;
    for bit in 0..9 {
        if (flags >> bit) & 1 == 1 {
            if bit < 8 {
                b0 |= 1 << (7 - bit);
            } else {
                b1 |= 1 << (15 - bit);
            }
        }
    }
    let bitstring = if b1 != 0 {
        der_bit_string_unused(&[b0, b1], 7)
    } else {
        let unused = if b0 == 0 { 0 } else { b0.trailing_zeros() as u8 };
        der_bit_string_unused(&[b0], unused)
    };
    let mut seq = vec![der_oid(&[2, 5, 29, 15])];
    if critical {
        seq.push(der_bool(true));
    }
    seq.push(der_octet_string(&bitstring));
    der_seq(&seq)
}

pub fn ext_eku(oids: &[&[u32]]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = oids.iter().map(|o| der_oid(o)).collect();
    der_seq(&[der_oid(&[2, 5, 29, 37]), der_octet_string(&der_seq(&items))])
}

pub fn ext_san_dns(names: &[&str]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = names
        .iter()
        .map(|n| der_tlv(0x82, n.as_bytes()))
        .collect();
    der_seq(&[der_oid(&[2, 5, 29, 17]), der_octet_string(&der_seq(&items))])
}

pub fn ext_ski(key_id: &[u8]) -> Vec<u8> {
    der_seq(&[
        der_oid(&[2, 5, 29, 14]),
        der_octet_string(&der_octet_string(key_id)),
    ])
}

pub fn ext_aki(key_id: &[u8]) -> Vec<u8> {
    let seq = der_seq(&[der_tlv(0x80, key_id)]);
    der_seq(&[der_oid(&[2, 5, 29, 35]), der_octet_string(&seq)])
}

pub fn ext_raw(oid: &[u32], critical: bool, value_bytes: &[u8]) -> Vec<u8> {
    let mut seq = vec![der_oid(oid)];
    if critical {
        seq.push(der_bool(true));
    }
    seq.push(der_octet_string(value_bytes));
    der_seq(&seq)
}

pub enum TestSigner {
    P256(EcdsaKeyPair),
    P384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    /// Unsigned/synthetic signature bytes with an arbitrary signature AlgorithmIdentifier.
    Synthetic {
        sig_alg: Vec<u8>,
        sig_bytes: Vec<u8>,
    },
}

impl TestSigner {
    pub fn new_p256() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self::P256(kp)
    }

    pub fn new_p384() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self::P384(kp)
    }

    pub fn new_ed25519() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        Self::Ed25519(kp)
    }

    pub fn spki(&self) -> Vec<u8> {
        match self {
            Self::P256(kp) => spki_ec(&[1, 2, 840, 10045, 3, 1, 7], kp.public_key().as_ref()),
            Self::P384(kp) => spki_ec(&[1, 3, 132, 0, 34], kp.public_key().as_ref()),
            Self::Ed25519(kp) => spki_ed25519(kp.public_key().as_ref()),
            Self::Synthetic { .. } => panic!("synthetic signer has no intrinsic spki"),
        }
    }

    pub fn key_id(&self) -> Vec<u8> {
        Sha256::digest(self.spki())[..20].to_vec()
    }

    pub fn sig_alg(&self) -> Vec<u8> {
        match self {
            Self::P256(_) => der_alg_id(&[1, 2, 840, 10045, 4, 3, 2], None),
            Self::P384(_) => der_alg_id(&[1, 2, 840, 10045, 4, 3, 3], None),
            Self::Ed25519(_) => der_alg_id(&[1, 3, 101, 112], None),
            Self::Synthetic { sig_alg, .. } => sig_alg.clone(),
        }
    }

    pub fn sign(&self, tbs: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match self {
            Self::P256(kp) => kp.sign(&rng, tbs).unwrap().as_ref().to_vec(),
            Self::P384(kp) => kp.sign(&rng, tbs).unwrap().as_ref().to_vec(),
            Self::Ed25519(kp) => kp.sign(tbs).as_ref().to_vec(),
            Self::Synthetic { sig_bytes, .. } => sig_bytes.clone(),
        }
    }
}

pub struct CertSpec<'a> {
    pub serial: u64,
    pub subject_cn: &'a str,
    pub issuer_cn: &'a str,
    pub not_before: &'a str,
    pub not_after: &'a str,
    pub spki: Vec<u8>,
    pub extensions: Vec<Vec<u8>>,
}

pub fn build_signed_cert(spec: &CertSpec<'_>, signer: &TestSigner) -> Vec<u8> {
    let version = der_tlv(0xa0, &der_int_u64(2)); // v3
    let serial = der_int_u64(spec.serial);
    let sig_alg = signer.sig_alg();
    let issuer = der_name_cn(spec.issuer_cn);
    let validity = der_seq(&[
        der_generalized_time(spec.not_before),
        der_generalized_time(spec.not_after),
    ]);
    let subject = der_name_cn(spec.subject_cn);

    let mut tbs_fields = vec![
        version,
        serial,
        sig_alg.clone(),
        issuer,
        validity,
        subject,
        spec.spki.clone(),
    ];
    if !spec.extensions.is_empty() {
        let exts_seq = der_seq(&spec.extensions);
        tbs_fields.push(der_tlv(0xa3, &exts_seq));
    }
    let tbs = der_seq(&tbs_fields);
    let sig = signer.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

pub fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// Build an EC P-384 `EcdsaKeyPair` with small scalar `d` (`1..=255`) using `ring`
/// to verify `scalar_mult_base_uncompressed` against `ring` itself!
pub fn make_weak_p384_signer(d: u8) -> TestSigner {
    let q = scalar_mult_base_uncompressed("1.3.132.0.34", u32::from(d)).unwrap();
    let mut priv_bytes = [0u8; 48];
    priv_bytes[47] = d;
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P384_SHA384_ASN1_SIGNING,
        &priv_bytes,
        &q,
        &rng,
    )
    .expect("ring verified scalar multiplication matches Q = d*G");
    TestSigner::P384(kp)
}

pub fn make_weak_p256_signer(d: u8) -> TestSigner {
    let q = scalar_mult_base_uncompressed("1.2.840.10045.3.1.7", u32::from(d)).unwrap();
    let mut priv_bytes = [0u8; 32];
    priv_bytes[31] = d;
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &priv_bytes,
        &q,
        &rng,
    )
    .expect("ring verified scalar multiplication matches Q = d*G");
    TestSigner::P256(kp)
}

static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cert-check-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn default_scan_config() -> cert_check::scanner::ScanConfig {
    cert_check::scanner::ScanConfig {
        trust_store: None,
        blocklist: None,
        allow_revocation_unknown: true,
        fetch_external: false,
        min_rsa_bits: 2048,
        lua_check: None,
        rescan: false,
        batch_size: 64,
        checkpoint_report: None,
        checkpoint_format: "json".into(),
        checkpoint_every: 0,
        quiet: true,
        ..Default::default()
    }
}

pub fn make_root_ca(cn: &str, signer: &TestSigner, serial: u64, path_len: Option<u32>) -> Vec<u8> {
    build_signed_cert(
        &CertSpec {
            serial,
            subject_cn: cn,
            issuer_cn: cn,
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: signer.spki(),
            extensions: vec![
                ext_basic_constraints(true, path_len, true),
                ext_key_usage((1 << 5) | (1 << 6), true), // keyCertSign | cRLSign
                ext_ski(&signer.key_id()),
            ],
        },
        signer,
    )
}

pub fn make_leaf(
    cn: &str,
    issuer_cn: &str,
    subject_signer: &TestSigner,
    issuer_signer: &TestSigner,
    serial: u64,
    not_before: &str,
    not_after: &str,
) -> Vec<u8> {
    build_signed_cert(
        &CertSpec {
            serial,
            subject_cn: cn,
            issuer_cn,
            not_before,
            not_after,
            spki: subject_signer.spki(),
            extensions: vec![
                ext_basic_constraints(false, None, true),
                ext_key_usage(1 << 0, true), // digitalSignature
                ext_eku(&[&[1, 3, 6, 1, 5, 5, 7, 3, 1], &[1, 3, 6, 1, 5, 5, 7, 3, 3]]),
                ext_san_dns(&[cn]),
                ext_ski(&subject_signer.key_id()),
                ext_aki(&issuer_signer.key_id()),
            ],
        },
        issuer_signer,
    )
}
