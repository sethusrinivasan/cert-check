//! Structural RSA public-key audits and cross-inventory batch GCD shared-prime detection.

use std::{collections::HashSet, sync::OnceLock};

use super::{bignat::BigNat, crypto_finding, trim_leading_zeros};
use crate::model::Finding;

/// Small primes used for fast RSA modulus factor screening.
const SMALL_PRIMES: &[u64] = &[
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
    97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
    193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293,
    307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
    421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541,
    547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653,
    659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787,
    797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919,
    929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
];

pub(super) fn audit_rsa_public_key(
    rsa: &x509_parser::public_key::RSAPublicKey<'_>,
    findings: &mut Vec<Finding>,
) {
    let mod_bytes = trim_leading_zeros(rsa.modulus);
    if mod_bytes.is_empty() || (mod_bytes.len() == 1 && mod_bytes[0] <= 1) {
        findings.push(crypto_finding(
            "critical",
            "degenerate_rsa_key",
            "RSA modulus is zero or one.".into(),
            "Reject and reissue the certificate with a properly generated RSA key.",
            "A degenerate RSA modulus provides zero cryptographic security.",
        ));
        return;
    }

    if let Some(factor) = small_prime_factor(mod_bytes) {
        findings.push(crypto_finding(
            "critical",
            "weak_rsa_small_factor",
            format!("RSA modulus is divisible by small prime {factor}."),
            "Immediately revoke and reissue the certificate from a CSPRNG-backed key generator.",
            "A composite RSA modulus sharing a small prime factor can be trivially factored.",
        ));
    }

    if mod_bytes.len() >= 64 && matches_roca_fingerprint(mod_bytes) {
        findings.push(crypto_finding(
            "critical",
            "roca_vulnerable_rsa_key",
            "RSA modulus matches the Infineon ROCA (CVE-2017-15361) structured prime fingerprint.".into(),
            "Immediately revoke and replace this RSA keypair and update affected TPM/smartcard/HSM firmware.",
            "Critical because ROCA primes enable practical Coppersmith factorization of the RSA modulus from public key bytes alone.",
        ));
    }

    if mod_bytes.len() >= 32 && is_fermat_close_prime_modulus(mod_bytes) {
        findings.push(crypto_finding(
            "critical",
            "fermat_factorizable_rsa_key",
            "RSA modulus primes p and q lie within Fermat close-prime proximity of sqrt(N).".into(),
            "Immediately revoke and reissue the RSA keypair using an approved prime generator.",
            "Critical because primes too close together violate NIST SP 800-56B separation bounds and factor near-instantly via Fermat's method.",
        ));
    }

    if let Ok(exp) = rsa.try_exponent() {
        if exp < 3 || exp % 2 == 0 {
            findings.push(crypto_finding(
                "critical",
                "weak_rsa_exponent",
                format!("RSA public exponent ({exp}) is invalid or trivially weak."),
                "Reissue with standard public exponent e=65537.",
                "RSA public exponents below 3 or even integers fail fundamental RSA security invariants.",
            ));
        } else if exp == 3 {
            findings.push(crypto_finding(
                "medium",
                "low_rsa_exponent",
                "RSA public key uses small exponent e=3.".into(),
                "Prefer e=65537 to avoid low-exponent padding/broadcast weaknesses.",
                "NIST SP 800-56B / modern PKI profiles recommend RSA exponent e=65537.",
            ));
        }
    }
}

fn small_prime_factor(big_endian: &[u8]) -> Option<u64> {
    for &prime in SMALL_PRIMES {
        let mut rem = 0u64;
        for &byte in big_endian {
            rem = ((rem << 8) | u64::from(byte)) % prime;
        }
        if rem == 0 {
            return Some(prime);
        }
    }
    None
}

/// Pure-Rust Nemec et al. (ACM CCS 2017) ROCA (`CVE-2017-15361`) primorial subgroup check.
/// For ROCA RSA moduli N = p * q where p, q = k*M + 65537^a (mod M), N mod r_i belongs to <65537> mod r_i
/// for all primes r_i | M. Testing the 38 odd primorial primes <= 167 yields < 5e-14 false-positive rate.
pub fn matches_roca_fingerprint(mod_bytes: &[u8]) -> bool {
    const ROCA_PRIMES: [u16; 38] = [
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
    ];
    static TABLES: OnceLock<Vec<(u16, [bool; 167])>> = OnceLock::new();
    let tables = TABLES.get_or_init(|| {
        // Order largest primes first (`167`, `163`, ...) for faster rejection on random keys.
        let mut ordered = ROCA_PRIMES.to_vec();
        ordered.sort_by_key(|&p| std::cmp::Reverse(p));
        ordered
            .into_iter()
            .filter_map(|p| {
                let g = (65537u32 % u32::from(p)) as u16;
                if g == 0 {
                    return None;
                }
                let mut allowed = [false; 167];
                let mut cur = 1u16 % p;
                for _ in 0..p {
                    if allowed[cur as usize] {
                        break;
                    }
                    allowed[cur as usize] = true;
                    cur = ((u32::from(cur) * u32::from(g)) % u32::from(p)) as u16;
                }
                Some((p, allowed))
            })
            .collect()
    });

    if mod_bytes.last().copied().unwrap_or(0) & 1 == 0 {
        return false;
    }
    for (p, allowed) in tables {
        let p_u64 = u64::from(*p);
        let mut rem = 0u64;
        for &byte in mod_bytes {
            rem = ((rem << 8) | u64::from(byte)) % p_u64;
        }
        if !allowed[rem as usize] {
            return false;
        }
    }
    true
}

/// Detect RSA moduli whose prime factors `p` and `q` lie dangerously close to `sqrt(N)` (`<= 8` Fermat steps).
fn is_fermat_close_prime_modulus(mod_bytes: &[u8]) -> bool {
    if mod_bytes.last().copied().unwrap_or(0) & 1 == 0 {
        return false;
    }
    let n = BigNat::from_be_slice(mod_bytes);
    let root = n.isqrt_fast();
    let root_sq = root.mul(&root);
    if root_sq == n {
        return true;
    }
    // Advance iteratively: (a+1)^2 - N = (a^2 - N) + 2a + 1 using cheap additions only.
    let one = BigNat::from_u64(1);
    let mut a = root.add(&one);
    let mut diff = root_sq.add(&root).add(&root).add(&one).sub(&n);
    for _ in 0..8 {
        if diff.is_perfect_square_fast() {
            return true;
        }
        diff = diff.add(&a).add(&a).add(&one);
        a = a.add(&one);
    }
    false
}

/// Find all RSA moduli (stripped big-endian bytes) sharing a prime factor `gcd(N_i, N_j) > 1`
/// across distinct moduli in the inventory using Bernstein's product-tree / remainder-tree batch GCD.
pub(super) fn find_shared_rsa_prime_moduli_with_progress<'a, F: FnMut(&str, usize, usize)>(
    moduli: impl Iterator<Item = &'a Vec<u8>>,
    progress_cb: &mut F,
) -> HashSet<Vec<u8>> {
    let entries: Vec<(Vec<u8>, BigNat)> = moduli
        .map(|bytes| (bytes.clone(), BigNat::from_be_slice(bytes)))
        .filter(|(_, bn)| !bn.is_zero() && !bn.is_one() && bn.is_odd())
        .collect();
    if entries.len() < 2 {
        return HashSet::new();
    }
    // On edge WASM Workers (10 ms free-tier CPU cap), large multi-hundred-key product trees exceed
    // the edge CPU budget; native CLI, `serve`, and `mcp` run batch GCD across full inventories.
    if cfg!(target_arch = "wasm32") && entries.len() > 24 {
        return HashSet::new();
    }
    let mut vulnerable = HashSet::new();
    let chunks: Vec<&[(Vec<u8>, BigNat)]> = entries.chunks(256).collect();
    let total_chunks = chunks.len().max(1);
    for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
        if chunk.len() < 2 {
            continue;
        }
        let nums: Vec<BigNat> = chunk.iter().map(|(_, bn)| bn.clone()).collect();
        let remainders = batch_gcd_remainders_with_progress(&nums, |done, total| {
            progress_cb(
                "Batch GCD",
                chunk_idx * total + done,
                total_chunks * total,
            );
        });
        for ((orig_bytes, n), rem) in chunk.iter().zip(remainders.into_iter()) {
            let quot = rem.div_rem(n).0;
            let g = quot.gcd(n);
            if !g.is_one() && g != *n {
                vulnerable.insert(orig_bytes.clone());
            }
        }
    }
    vulnerable
}

fn batch_gcd_remainders_with_progress<F: FnMut(usize, usize)>(
    nums: &[BigNat],
    mut progress_cb: F,
) -> Vec<BigNat> {
    let mut tree: Vec<Vec<BigNat>> = vec![nums.to_vec()];
    let expected_levels = (nums.len().next_power_of_two().trailing_zeros() as usize).max(1);
    let total_steps = expected_levels * 2;
    let mut step = 0usize;
    while tree.last().unwrap().len() > 1 {
        let prev = tree.last().unwrap();
        let mut next = Vec::with_capacity(prev.len().div_ceil(2));
        for pair in prev.chunks(2) {
            if pair.len() == 2 {
                next.push(pair[0].mul(&pair[1]));
            } else {
                next.push(pair[0].clone());
            }
        }
        tree.push(next);
        step += 1;
        progress_cb(step.min(total_steps), total_steps);
    }
    let mut rems = tree.pop().unwrap();
    for level in tree.into_iter().rev() {
        let mut next_rems = Vec::with_capacity(level.len());
        for (idx, item) in level.iter().enumerate() {
            let parent_rem = &rems[idx / 2];
            let sq = item.mul(item);
            next_rems.push(parent_rem.rem(&sq));
        }
        rems = next_rems;
        step += 1;
        progress_cb(step.min(total_steps), total_steps);
    }
    progress_cb(total_steps, total_steps);
    rems
}
