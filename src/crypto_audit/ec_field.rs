//! Fixed-width 384-bit Montgomery finite-field and Jacobian elliptic-curve
//! arithmetic for NIST P-256 and P-384.

use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Curve {
    P256,
    P384,
}

impl Curve {
    pub(super) fn coord_bytes(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
        }
    }

    pub(super) fn params(self) -> CurveParams {
        match self {
            Curve::P256 => p256_params(),
            Curve::P384 => p384_params(),
        }
    }
}

pub(super) struct CurveParams {
    pub(super) p: U384,
    pub(super) b: U384,
    pub(super) gx: U384,
    pub(super) gy: U384,
    pub(super) coord_bytes: usize,
}

/// Fixed-width 384-bit unsigned integer stored in 6 little-endian 64-bit limbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct U384(pub(super) [u64; 6]);

impl U384 {
    pub(super) const ZERO: Self = Self([0; 6]);
    pub(super) const ONE: Self = Self([1, 0, 0, 0, 0, 0]);

    pub(super) fn from_be_slice(bytes: &[u8]) -> Self {
        let mut padded = [0u8; 48];
        let start = 48 - bytes.len();
        padded[start..].copy_from_slice(bytes);
        let mut limbs = [0u64; 6];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let off = 48 - (i + 1) * 8;
            *limb = u64::from_be_bytes(padded[off..off + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    pub(super) fn to_be_vec(self, len: usize) -> Vec<u8> {
        let mut full = [0u8; 48];
        for (i, limb) in self.0.iter().enumerate() {
            let off = 48 - (i + 1) * 8;
            full[off..off + 8].copy_from_slice(&limb.to_be_bytes());
        }
        full[48 - len..].to_vec()
    }

    pub(super) fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }

    pub(super) fn gte(self, other: &Self) -> bool {
        for i in (0..6).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i] > other.0[i];
            }
        }
        true
    }

    pub(super) fn bit(self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }
}

fn add_raw(a: U384, b: U384) -> (U384, bool) {
    let mut out = [0u64; 6];
    let mut carry = 0u128;
    for (i, slot) in out.iter_mut().enumerate() {
        let sum = u128::from(a.0[i]) + u128::from(b.0[i]) + carry;
        *slot = sum as u64;
        carry = sum >> 64;
    }
    (U384(out), carry != 0)
}

fn sub_raw(a: U384, b: U384) -> U384 {
    let mut out = [0u64; 6];
    let mut borrow = 0i128;
    for (i, slot) in out.iter_mut().enumerate() {
        let diff = i128::from(a.0[i]) - i128::from(b.0[i]) - borrow;
        if diff < 0 {
            *slot = (diff + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            *slot = diff as u64;
            borrow = 0;
        }
    }
    U384(out)
}

pub(super) fn add_mod(a: U384, b: U384, p: &U384) -> U384 {
    let (sum, carry) = add_raw(a, b);
    if carry || sum.gte(p) {
        sub_raw(sum, *p)
    } else {
        sum
    }
}

pub(super) fn sub_mod(a: U384, b: U384, p: &U384) -> U384 {
    if a.gte(&b) {
        sub_raw(a, b)
    } else {
        let (sum, _) = add_raw(a, *p);
        sub_raw(sum, b)
    }
}

fn mont_n0_inv(p0: u64) -> u64 {
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(p0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

fn compute_r2_mod_p(p: &U384) -> U384 {
    let mut acc = U384::ONE;
    for _ in 0..768 {
        acc = add_mod(acc, acc, p);
    }
    acc
}

fn mont_constants(p: &U384) -> (u64, U384) {
    static P256_CONST: OnceLock<(U384, u64, U384)> = OnceLock::new();
    static P384_CONST: OnceLock<(U384, u64, U384)> = OnceLock::new();

    let c256 = P256_CONST.get_or_init(|| {
        let p256 = p256_params().p;
        (p256, mont_n0_inv(p256.0[0]), compute_r2_mod_p(&p256))
    });
    if *p == c256.0 {
        return (c256.1, c256.2);
    }

    let c384 = P384_CONST.get_or_init(|| {
        let p384 = p384_params().p;
        (p384, mont_n0_inv(p384.0[0]), compute_r2_mod_p(&p384))
    });
    if *p == c384.0 {
        return (c384.1, c384.2);
    }

    (mont_n0_inv(p.0[0]), compute_r2_mod_p(p))
}

fn mont_mul(a: U384, b: U384, p: &U384, n0_inv: u64) -> U384 {
    let mut t = [0u64; 8];
    for i in 0..6 {
        let mut carry = 0u128;
        let ai = u128::from(a.0[i]);
        for (tj, &bj) in t[..6].iter_mut().zip(b.0.iter()) {
            let sum = u128::from(*tj) + ai * u128::from(bj) + carry;
            *tj = sum as u64;
            carry = sum >> 64;
        }
        let sum_hi = u128::from(t[6]) + carry;
        t[6] = sum_hi as u64;
        t[7] = (sum_hi >> 64) as u64;

        let m = t[0].wrapping_mul(n0_inv);
        let mut carry2 = (u128::from(t[0]) + u128::from(m) * u128::from(p.0[0])) >> 64;
        for j in 1..6 {
            let sum = u128::from(t[j]) + u128::from(m) * u128::from(p.0[j]) + carry2;
            t[j - 1] = sum as u64;
            carry2 = sum >> 64;
        }
        let sum6 = u128::from(t[6]) + carry2;
        t[5] = sum6 as u64;
        t[6] = t[7] + (sum6 >> 64) as u64;
        t[7] = 0;
    }
    let res = U384([t[0], t[1], t[2], t[3], t[4], t[5]]);
    if t[6] != 0 || res.gte(p) {
        sub_raw(res, *p)
    } else {
        res
    }
}

pub(super) fn mul_mod(a: U384, b: U384, p: &U384) -> U384 {
    let (n0_inv, r2) = mont_constants(p);
    let ab_r_inv = mont_mul(a, b, p, n0_inv);
    mont_mul(ab_r_inv, r2, p, n0_inv)
}

fn pow_mod(base: U384, exp: U384, p: &U384) -> U384 {
    let mut res = U384::ONE;
    let mut cur = base;
    for bit_idx in 0..384 {
        if exp.bit(bit_idx) {
            res = mul_mod(res, cur, p);
        }
        cur = mul_mod(cur, cur, p);
    }
    res
}

pub(super) fn inv_mod(a: U384, p: &U384) -> U384 {
    // Fermat's little theorem: a^(p - 2) mod p (valid since p is prime and a != 0).
    let two = U384([2, 0, 0, 0, 0, 0]);
    let exp = sub_raw(*p, two);
    pow_mod(a, exp, p)
}

#[derive(Clone, Copy)]
pub(super) struct JacobianPoint {
    pub(super) x: U384,
    pub(super) y: U384,
    pub(super) z: U384,
}

impl JacobianPoint {
    pub(super) fn double(self, p: &U384) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self {
                x: U384::ONE,
                y: U384::ONE,
                z: U384::ZERO,
            };
        }
        // Short Weierstrass curve with a = -3 mod p:
        // delta = Z^2, gamma = Y^2, beta = X*gamma, alpha = 3*(X-delta)*(X+delta)
        let delta = mul_mod(self.z, self.z, p);
        let gamma = mul_mod(self.y, self.y, p);
        let beta = mul_mod(self.x, gamma, p);
        let x_minus_d = sub_mod(self.x, delta, p);
        let x_plus_d = add_mod(self.x, delta, p);
        let prod = mul_mod(x_minus_d, x_plus_d, p);
        let alpha = add_mod(add_mod(prod, prod, p), prod, p);

        let two_beta = add_mod(beta, beta, p);
        let four_b = add_mod(two_beta, two_beta, p);
        let eight_b = add_mod(four_b, four_b, p);
        let x3 = sub_mod(mul_mod(alpha, alpha, p), eight_b, p);

        let g2 = mul_mod(gamma, gamma, p);
        let g2_2 = add_mod(g2, g2, p);
        let g2_4 = add_mod(g2_2, g2_2, p);
        let g2_8 = add_mod(g2_4, g2_4, p);
        let y3 = sub_mod(mul_mod(alpha, sub_mod(four_b, x3, p), p), g2_8, p);
        let y_plus_z = add_mod(self.y, self.z, p);
        let z3 = sub_mod(sub_mod(mul_mod(y_plus_z, y_plus_z, p), gamma, p), delta, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    pub(super) fn add_affine(self, ax: U384, ay: U384, p: &U384) -> Self {
        if self.z.is_zero() {
            return Self {
                x: ax,
                y: ay,
                z: U384::ONE,
            };
        }
        // Mixed Jacobian-affine addition (Z2 = 1):
        let z1z1 = mul_mod(self.z, self.z, p);
        let u2 = mul_mod(ax, z1z1, p);
        let s2 = mul_mod(ay, mul_mod(self.z, z1z1, p), p);
        let h = sub_mod(u2, self.x, p);
        let r_half = sub_mod(s2, self.y, p);
        if h.is_zero() {
            if r_half.is_zero() {
                return self.double(p);
            }
            return Self {
                x: U384::ONE,
                y: U384::ONE,
                z: U384::ZERO,
            };
        }
        let hh = mul_mod(h, h, p);
        let hhh = mul_mod(h, hh, p);
        let v = mul_mod(self.x, hh, p);
        let two_v = add_mod(v, v, p);
        let x3 = sub_mod(sub_mod(mul_mod(r_half, r_half, p), hhh, p), two_v, p);
        let y3 = sub_mod(
            mul_mod(r_half, sub_mod(v, x3, p), p),
            mul_mod(self.y, hhh, p),
            p,
        );
        let z3 = mul_mod(self.z, h, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
}

pub(super) fn is_on_curve(x: &U384, y: &U384, params: &CurveParams) -> bool {
    let p = &params.p;
    let y2 = mul_mod(*y, *y, p);
    let x2 = mul_mod(*x, *x, p);
    let x3 = mul_mod(x2, *x, p);
    let three_x = add_mod(add_mod(*x, *x, p), *x, p);
    let rhs = add_mod(sub_mod(x3, three_x, p), params.b, p);
    y2 == rhs
}

pub(super) fn scalar_mult_base_jacobian(params: &CurveParams, d: u32) -> JacobianPoint {
    let mut acc = JacobianPoint {
        x: U384::ONE,
        y: U384::ONE,
        z: U384::ZERO,
    };
    for bit in (0..32).rev() {
        acc = acc.double(&params.p);
        if ((d >> bit) & 1) == 1 {
            acc = acc.add_affine(params.gx, params.gy, &params.p);
        }
    }
    acc
}

fn hex_u384(hex_str: &str) -> U384 {
    let bytes = hex::decode(hex_str).expect("valid static curve constant hex");
    U384::from_be_slice(&bytes)
}

fn p256_params() -> CurveParams {
    CurveParams {
        p: hex_u384("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        b: hex_u384("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        gx: hex_u384("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
        gy: hex_u384("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        coord_bytes: 32,
    }
}

fn p384_params() -> CurveParams {
    CurveParams {
        p: hex_u384(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        ),
        b: hex_u384(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        ),
        gx: hex_u384(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        ),
        gy: hex_u384(
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        ),
        coord_bytes: 48,
    }
}
