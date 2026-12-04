//! Elliptic-curve public key audits (NIST P-256, P-384, P-521, Ed25519) and
//! pure-Rust Montgomery/Jacobian small-scalar sweeps (`CVE-2026-111943` failure class).

use std::{collections::HashMap, sync::OnceLock};
use x509_parser::{prelude::*, public_key::PublicKey};

use super::{
    bignat::BigNat,
    crypto_finding,
    ec_field::{
        inv_mod, is_on_curve, mul_mod, scalar_mult_base_jacobian, sub_mod, Curve, JacobianPoint,
        U384,
    },
};
use crate::model::Finding;

/// Maximum small private scalar `d` precomputed per NIST curve (`1..=512`).
/// Covers all single-byte scalars (`1..=255`, such as the CVE-2026-111943 values
/// `4, 56, 66, 115, 155, 156, 230, 237`) and up to 9-bit scalars in O(1) lookup.
const SMALL_SCALAR_LIMIT: usize = 512;

/// Compact pre-extracted EC target for chunked small-scalar sweeps without re-parsing PEM/X.509.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompactEcTarget {
    pub fingerprint_sha256: String,
    pub curve: String,
    pub point_hex: String,
}

/// Outcome of an exhaustive EC small-scalar sweep across `start_d..=max_d`.
#[derive(Debug, Clone, Default)]
pub struct ScalarSweepResult {
    pub matches: HashMap<i64, Vec<Finding>>,
    pub last_checked_d: u32,
    pub timed_out: bool,
    pub p256_targets: usize,
    pub p384_targets: usize,
}

pub(super) fn audit_ec_public_key(
    curve_oid: &str,
    raw_point: &[u8],
    findings: &mut Vec<Finding>,
) {
    if curve_oid == "1.3.132.0.35" {
        audit_p521_public_key(raw_point, findings);
        return;
    }
    let curve = match curve_oid {
        "1.2.840.10045.3.1.7" => Curve::P256,
        "1.3.132.0.34" => Curve::P384,
        _ => return,
    };

    let coord_len = curve.coord_bytes();
    if raw_point.len() != 1 + 2 * coord_len || raw_point[0] != 0x04 {
        // Compressed or malformed EC point; only uncompressed 0x04||X||Y is standard in PKIX.
        if raw_point.is_empty() || (raw_point[0] != 0x02 && raw_point[0] != 0x03) {
            findings.push(crypto_finding(
                "critical",
                "invalid_ec_public_key",
                "EC public key point encoding is malformed.".into(),
                "Reissue the certificate with a valid SEC1 uncompressed curve point.",
                "Malformed EC SubjectPublicKeyInfo violates RFC 5480 / SEC1 point validation.",
            ));
        }
        return;
    }

    let x = U384::from_be_slice(&raw_point[1..1 + coord_len]);
    let y = U384::from_be_slice(&raw_point[1 + coord_len..]);
    let params = curve.params();

    if x.gte(&params.p) || y.gte(&params.p) || (x.is_zero() && y.is_zero()) {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            "EC public key coordinates are out of field range or represent the point at infinity."
                .into(),
            "Reissue the certificate with a valid elliptic-curve keypair.",
            "Out-of-range or identity EC points violate NIST SP 800-56A public-key validation.",
        ));
        return;
    }

    if !is_on_curve(&x, &y, &params) {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            format!(
                "EC public key point does not lie on curve {} (invalid-curve point).",
                curve.name()
            ),
            "Revoke and reissue immediately with a validated EC keypair.",
            "Invalid-curve EC points violate NIST SP 800-56A / RFC 5480 and indicate key corruption or invalid-curve attack.",
        ));
        return;
    }

    if let Some(d) = lookup_small_ec_scalar(curve, raw_point) {
        findings.push(crypto_finding(
            "critical",
            "low_entropy_ec_key",
            format!(
                "EC {} public key matches a trivially recoverable small private scalar (d = {d}).",
                curve.name()
            ),
            "Immediately revoke and distrust this certificate and any issued children; private key is trivially recoverable.",
            "Critical because the private scalar falls within the trivial brute-force range (same flaw class as CVE-2026-111943 / eMudhra P-384).",
        ));
    }
}

pub(super) fn is_deprecated_or_weak_curve_oid(oid: &str) -> bool {
    matches!(
        oid,
        "1.2.840.10045.3.1.1" // prime192v1 / P-192
            | "1.2.840.10045.3.1.2" // prime192v2
            | "1.2.840.10045.3.1.3" // prime192v3
            | "1.2.840.10045.3.1.4" // prime239v1 (non-NIST)
            | "1.3.132.0.8" // secp160r1
            | "1.3.132.0.30" // secp160r2
            | "1.3.132.0.31" // secp192k1
            | "1.3.132.0.32" // secp224k1
            | "1.3.132.0.6" // secp112r1
            | "1.3.132.0.7" // secp112r2
            | "1.3.132.0.28" // secp128r1
            | "1.3.132.0.29" // secp128r2
    )
}

pub(super) fn audit_ed25519_key(raw: &[u8], findings: &mut Vec<Finding>) {
    // Low-order torsion points on Curve25519/Ed25519 in compressed 32-byte LE format.
    const SMALL_ORDER_ED25519: &[[u8; 32]] = &[
        [0u8; 32],
        [
            0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0x80,
        ],
        [
            0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0x80,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ],
    ];
    if raw.len() != 32 || SMALL_ORDER_ED25519.iter().any(|bad| bad.as_slice() == raw) {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            "Ed25519 public key has invalid length or represents a low-order torsion point.".into(),
            "Reissue with a valid prime-order Ed25519 public key.",
            "Low-order or malformed Ed25519 keys fail cofactor validation and accept forged signatures.",
        ));
    }
}

fn audit_p521_public_key(raw_point: &[u8], findings: &mut Vec<Finding>) {
    const P521_COORD_BYTES: usize = 66;
    if raw_point.len() != 1 + 2 * P521_COORD_BYTES || raw_point[0] != 0x04 {
        if raw_point.is_empty() || (raw_point[0] != 0x02 && raw_point[0] != 0x03) {
            findings.push(crypto_finding(
                "critical",
                "invalid_ec_public_key",
                "P-521 EC public key point encoding is malformed.".into(),
                "Reissue with a valid SEC1 uncompressed P-521 point.",
                "Malformed P-521 EC SubjectPublicKeyInfo violates RFC 5480 / SEC1 point validation.",
            ));
        }
        return;
    }
    let p_p521 = BigNat::from_be_slice(
        &hex::decode("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
            .expect("valid P-521 prime"),
    );
    let b_p521 = BigNat::from_be_slice(
        &hex::decode("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00")
            .expect("valid P-521 b"),
    );
    let x = BigNat::from_be_slice(&raw_point[1..1 + P521_COORD_BYTES]);
    let y = BigNat::from_be_slice(&raw_point[1 + P521_COORD_BYTES..]);
    if x.cmp(&p_p521) != std::cmp::Ordering::Less
        || y.cmp(&p_p521) != std::cmp::Ordering::Less
        || (x.is_zero() && y.is_zero())
    {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            "P-521 EC public key coordinates are out of field range or represent the point at infinity.".into(),
            "Reissue the certificate with a valid P-521 keypair.",
            "Out-of-range or identity EC points violate NIST SP 800-56A public-key validation.",
        ));
        return;
    }
    // Check y^2 == x^3 - 3x + b (mod p)
    let lhs = y.mul(&y).rem(&p_p521);
    let x2 = x.mul(&x).rem(&p_p521);
    let x3 = x2.mul(&x).rem(&p_p521);
    let three_x = x.mul(&BigNat::from_u64(3)).rem(&p_p521);
    let rhs = x3
        .add(&p_p521)
        .sub(&three_x)
        .add(&b_p521)
        .rem(&p_p521);
    if lhs != rhs {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            "EC public key point does not lie on curve P-521 (invalid-curve point).".into(),
            "Revoke and reissue immediately with a validated P-521 keypair.",
            "Invalid-curve EC points violate NIST SP 800-56A / RFC 5480.",
        ));
    }
}
fn build_small_scalar_table(curve: Curve) -> HashMap<Vec<u8>, u32> {
    let params = curve.params();
    let p = &params.p;

    let mut jacobian_points = Vec::with_capacity(SMALL_SCALAR_LIMIT);
    let mut cur = JacobianPoint {
        x: params.gx,
        y: params.gy,
        z: U384::ONE,
    };
    jacobian_points.push(cur);
    for _ in 2..=SMALL_SCALAR_LIMIT {
        cur = cur.add_affine(params.gx, params.gy, p);
        jacobian_points.push(cur);
    }

    // Montgomery batch inversion: convert all Jacobian points to affine using ONE inv_mod.
    let mut prefix = Vec::with_capacity(SMALL_SCALAR_LIMIT);
    let mut acc = U384::ONE;
    for pt in &jacobian_points {
        prefix.push(acc);
        acc = mul_mod(acc, pt.z, p);
    }
    let mut inv_all = inv_mod(acc, p);

    let mut map = HashMap::with_capacity(SMALL_SCALAR_LIMIT);
    for idx in (0..SMALL_SCALAR_LIMIT).rev() {
        let pt = jacobian_points[idx];
        let z_inv = mul_mod(inv_all, prefix[idx], p);
        inv_all = mul_mod(inv_all, pt.z, p);

        let z_inv2 = mul_mod(z_inv, z_inv, p);
        let z_inv3 = mul_mod(z_inv2, z_inv, p);
        let ax = mul_mod(pt.x, z_inv2, p);
        let ay = mul_mod(pt.y, z_inv3, p);

        let mut encoded = Vec::with_capacity(1 + 2 * params.coord_bytes);
        encoded.push(0x04);
        encoded.extend_from_slice(&ax.to_be_vec(params.coord_bytes));
        encoded.extend_from_slice(&ay.to_be_vec(params.coord_bytes));
        map.insert(encoded, (idx + 1) as u32);
    }
    map
}

fn lookup_small_ec_scalar(curve: Curve, uncompressed_point: &[u8]) -> Option<u32> {
    static P256_TABLE: OnceLock<HashMap<Vec<u8>, u32>> = OnceLock::new();
    static P384_TABLE: OnceLock<HashMap<Vec<u8>, u32>> = OnceLock::new();

    let table = match curve {
        Curve::P256 => P256_TABLE.get_or_init(|| build_small_scalar_table(Curve::P256)),
        Curve::P384 => P384_TABLE.get_or_init(|| build_small_scalar_table(Curve::P384)),
    };
    table.get(uncompressed_point).copied()
}

/// Sweep pre-extracted `CompactEcTarget` entries across `start_d..=max_d` without re-parsing X.509 DER.
pub fn sweep_compact_ec_targets_range(
    targets: &[CompactEcTarget],
    start_d: u32,
    max_d: u32,
    time_budget_ms: Option<u64>,
) -> (Vec<(String, Finding)>, u32, bool, usize, usize) {
    let mut p256_targets: HashMap<Vec<u8>, Vec<(String, Vec<u8>)>> = HashMap::new();
    let mut p384_targets: HashMap<Vec<u8>, Vec<(String, Vec<u8>)>> = HashMap::new();

    for t in targets {
        let Ok(raw_point) = hex::decode(t.point_hex.trim()) else {
            continue;
        };
        match t.curve.as_str() {
            "P-256" | "1.2.840.10045.3.1.7" if raw_point.len() == 65 && raw_point[0] == 0x04 => {
                p256_targets
                    .entry(raw_point[1..33].to_vec())
                    .or_default()
                    .push((t.fingerprint_sha256.clone(), raw_point));
            }
            "P-384" | "1.3.132.0.34" if raw_point.len() == 97 && raw_point[0] == 0x04 => {
                p384_targets
                    .entry(raw_point[1..49].to_vec())
                    .or_default()
                    .push((t.fingerprint_sha256.clone(), raw_point));
            }
            _ => {}
        }
    }

    let p256_count: usize = p256_targets.values().map(Vec::len).sum();
    let p384_count: usize = p384_targets.values().map(Vec::len).sum();
    let start_d = start_d.max(1);
    if max_d < start_d || (p256_count == 0 && p384_count == 0) {
        return (Vec::new(), max_d, false, p256_count, p384_count);
    }

    let (hits, last_d, timed_out) = sweep_ec_target_maps(
        &p256_targets,
        &p384_targets,
        start_d,
        max_d,
        time_budget_ms,
        &mut |_, _, _| {},
    );
    (hits, last_d, timed_out, p256_count, p384_count)
}

fn sweep_ec_target_maps<K: Clone, F: FnMut(&str, u32, u32)>(
    p256_targets: &HashMap<Vec<u8>, Vec<(K, Vec<u8>)>>,
    p384_targets: &HashMap<Vec<u8>, Vec<(K, Vec<u8>)>>,
    start_d: u32,
    max_d: u32,
    time_budget_ms: Option<u64>,
    progress_cb: &mut F,
) -> (Vec<(K, Finding)>, u32, bool) {
    #[cfg(not(target_arch = "wasm32"))]
    let started = std::time::Instant::now();
    let deadline_exceeded = || -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(limit_ms) = time_budget_ms {
            return started.elapsed().as_millis() >= u128::from(limit_ms);
        }
        let _ = time_budget_ms;
        false
    };

    if deadline_exceeded() {
        return (Vec::new(), start_d.saturating_sub(1), true);
    }

    let mut matches = Vec::new();
    let mut timed_out = false;
    let mut per_curve_last: Vec<u32> = Vec::new();

    for (curve, targets) in [(Curve::P256, p256_targets), (Curve::P384, p384_targets)] {
        if targets.is_empty() {
            continue;
        }
        let params = curve.params();
        let p = &params.p;
        let mut cur = scalar_mult_base_jacobian(&params, start_d);
        let mut d = start_d;
        let mut curve_last = start_d.saturating_sub(1);
        const BATCH: usize = 256;

        while d <= max_d {
            if deadline_exceeded() {
                timed_out = true;
                break;
            }
            let count = ((max_d - d) as usize + 1).min(BATCH);
            let mut batch_pts = Vec::with_capacity(count);
            for offset in 0..count {
                if offset > 0 {
                    cur = cur.add_affine(params.gx, params.gy, p);
                }
                batch_pts.push((d + offset as u32, cur));
            }
            let mut prefix = Vec::with_capacity(count);
            let mut acc = U384::ONE;
            for (_, pt) in &batch_pts {
                prefix.push(acc);
                acc = mul_mod(acc, pt.z, p);
            }
            let mut inv_all = inv_mod(acc, p);
            for idx in (0..count).rev() {
                let (scalar_d, pt) = batch_pts[idx];
                let z_inv = mul_mod(inv_all, prefix[idx], p);
                inv_all = mul_mod(inv_all, pt.z, p);
                let z_inv2 = mul_mod(z_inv, z_inv, p);
                let ax = mul_mod(pt.x, z_inv2, p).to_be_vec(params.coord_bytes);
                if let Some(cert_matches) = targets.get(&ax) {
                    let z_inv3 = mul_mod(z_inv2, z_inv, p);
                    let ay = mul_mod(pt.y, z_inv3, p);
                    let neg_ay = sub_mod(*p, ay, p);
                    let ay_bytes = ay.to_be_vec(params.coord_bytes);
                    let neg_bytes = neg_ay.to_be_vec(params.coord_bytes);
                    for (cert_key, full_point) in cert_matches {
                        let y_slice = &full_point[1 + params.coord_bytes..];
                        if y_slice == ay_bytes.as_slice() || y_slice == neg_bytes.as_slice() {
                            let sign = if y_slice == ay_bytes.as_slice() {
                                ""
                            } else {
                                "-"
                            };
                            matches.push((
                                cert_key.clone(),
                                crypto_finding(
                                    "critical",
                                    "low_entropy_ec_key",
                                    format!(
                                        "EC {} public key matches a trivially recoverable small private scalar (d = {sign}{scalar_d}) discovered via exhaustive scalar sweep.",
                                        curve.name()
                                    ),
                                    "Immediately revoke and distrust this certificate and any issued children; private key is trivially recoverable.",
                                    "Critical because the private scalar falls within the brute-forceable small-scalar range (CVE-2026-111943 / eMudhra P-384 failure class).",
                                ),
                            ));
                        }
                    }
                }
            }
            let checked_end = d + count as u32 - 1;
            curve_last = checked_end;
            progress_cb(curve.name(), checked_end, max_d);
            if checked_end == max_d {
                break;
            }
            cur = cur.add_affine(params.gx, params.gy, p);
            d = checked_end + 1;
        }
        per_curve_last.push(curve_last);
        if timed_out {
            break;
        }
    }

    let last_checked_d = per_curve_last.into_iter().min().unwrap_or(max_d);
    (matches, last_checked_d, timed_out)
}

/// Exhaustively check NIST P-256 and P-384 certificates in `items` for recoverable small private
/// scalars `Q = +/- d * G` across `start_d..=max_d`, halting cleanly if `time_budget_ms` expires.
pub fn sweep_ec_small_scalars_range(
    items: &[(i64, Vec<u8>)],
    start_d: u32,
    max_d: u32,
    time_budget_ms: Option<u64>,
) -> ScalarSweepResult {
    sweep_ec_small_scalars_range_with_progress(items, start_d, max_d, time_budget_ms, |_, _, _| {})
}

/// Progress-reporting variant of [`sweep_ec_small_scalars_range`].
pub fn sweep_ec_small_scalars_range_with_progress<F: FnMut(&str, u32, u32)>(
    items: &[(i64, Vec<u8>)],
    start_d: u32,
    max_d: u32,
    time_budget_ms: Option<u64>,
    mut progress_cb: F,
) -> ScalarSweepResult {
    let mut result = ScalarSweepResult::default();
    let start_d = start_d.max(1);
    if max_d < start_d {
        return result;
    }

    type PointTargetMap = HashMap<Vec<u8>, Vec<(i64, Vec<u8>)>>;
    let mut p256_targets: PointTargetMap = HashMap::new();
    let mut p384_targets: PointTargetMap = HashMap::new();

    for (id, der) in items {
        let Ok((rem, cert)) = parse_x509_certificate(der) else {
            continue;
        };
        if !rem.is_empty() {
            continue;
        }
        let Ok(PublicKey::EC(ec)) = cert.public_key().parsed() else {
            continue;
        };
        let Some(curve_oid) = cert
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|o| o.to_id_string())
        else {
            continue;
        };
        let raw_point = ec.data();
        match curve_oid.as_str() {
            "1.2.840.10045.3.1.7" if raw_point.len() == 65 && raw_point[0] == 0x04 => {
                p256_targets
                    .entry(raw_point[1..33].to_vec())
                    .or_default()
                    .push((*id, raw_point.to_vec()));
            }
            "1.3.132.0.34" if raw_point.len() == 97 && raw_point[0] == 0x04 => {
                p384_targets
                    .entry(raw_point[1..49].to_vec())
                    .or_default()
                    .push((*id, raw_point.to_vec()));
            }
            _ => {}
        }
    }

    result.p256_targets = p256_targets.values().map(Vec::len).sum();
    result.p384_targets = p384_targets.values().map(Vec::len).sum();
    if result.p256_targets == 0 && result.p384_targets == 0 {
        result.last_checked_d = max_d;
        return result;
    }

    let (hits, last_checked_d, timed_out) = sweep_ec_target_maps(
        &p256_targets,
        &p384_targets,
        start_d,
        max_d,
        time_budget_ms,
        &mut progress_cb,
    );
    for (id, finding) in hits {
        result.matches.entry(id).or_default().push(finding);
    }
    result.last_checked_d = last_checked_d;
    result.timed_out = timed_out;
    result
}

/// Compute uncompressed SEC1 point `0x04 || X || Y` for `d * G` on `curve` (for testing/validation).
pub fn scalar_mult_base_uncompressed(curve_oid: &str, d: u32) -> Option<Vec<u8>> {
    let curve = match curve_oid {
        "1.2.840.10045.3.1.7" => Curve::P256,
        "1.3.132.0.34" => Curve::P384,
        _ => return None,
    };
    let params = curve.params();
    let p = &params.p;
    if d == 0 {
        return None;
    }
    let acc = scalar_mult_base_jacobian(&params, d);
    let z_inv = inv_mod(acc.z, p);
    let z_inv2 = mul_mod(z_inv, z_inv, p);
    let z_inv3 = mul_mod(z_inv2, z_inv, p);
    let ax = mul_mod(acc.x, z_inv2, p);
    let ay = mul_mod(acc.y, z_inv3, p);

    let mut out = Vec::with_capacity(1 + 2 * params.coord_bytes);
    out.push(0x04);
    out.extend_from_slice(&ax.to_be_vec(params.coord_bytes));
    out.extend_from_slice(&ay.to_be_vec(params.coord_bytes));
    Some(out)
}

