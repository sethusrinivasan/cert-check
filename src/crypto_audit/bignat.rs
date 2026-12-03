//! Arbitrary-width unsigned integer arithmetic (`u32` limbs, little-endian)
//! supporting P-521 field checks, Fermat close-prime detection, and batch GCD.

/// Arbitrary-width unsigned integer helper (`u32` limbs, little-endian).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BigNat {
    pub(super) limbs: Vec<u32>,
}

impl BigNat {
    pub(super) fn from_u64(v: u64) -> Self {
        let mut limbs = Vec::new();
        let lo = v as u32;
        let hi = (v >> 32) as u32;
        if hi != 0 {
            limbs.push(lo);
            limbs.push(hi);
        } else if lo != 0 {
            limbs.push(lo);
        }
        Self { limbs }
    }

    pub(super) fn from_be_slice(bytes: &[u8]) -> Self {
        let trimmed = super::trim_leading_zeros(bytes);
        if trimmed.is_empty() {
            return Self { limbs: Vec::new() };
        }
        let mut limbs = Vec::with_capacity(trimmed.len().div_ceil(4));
        let mut i = trimmed.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut val = 0u32;
            for &b in &trimmed[start..i] {
                val = (val << 8) | u32::from(b);
            }
            limbs.push(val);
            i = start;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn trim(&mut self) {
        while matches!(self.limbs.last(), Some(0)) {
            self.limbs.pop();
        }
    }

    pub(super) fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub(super) fn is_one(&self) -> bool {
        self.limbs.len() == 1 && self.limbs[0] == 1
    }

    pub(super) fn is_odd(&self) -> bool {
        !self.limbs.is_empty() && (self.limbs[0] & 1) == 1
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
            None => 0,
        }
    }

    pub(super) fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    pub(super) fn add(&self, other: &Self) -> Self {
        let max_len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(max_len + 1);
        let mut carry = 0u64;
        for i in 0..max_len {
            let a = u64::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u64::from(*other.limbs.get(i).unwrap_or(&0));
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    pub(super) fn sub(&self, other: &Self) -> Self {
        debug_assert!(self.cmp(other) != std::cmp::Ordering::Less);
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = i64::from(self.limbs[i]);
            let b = i64::from(*other.limbs.get(i).unwrap_or(&0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn from_limbs(slice: &[u32]) -> Self {
        let mut out = Self {
            limbs: slice.to_vec(),
        };
        out.trim();
        out
    }

    fn mul_schoolbook(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self { limbs: Vec::new() };
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = u64::from(a) * u64::from(b) + u64::from(out[i + j]) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    /// Karatsuba multiplication above 32 limbs (~1024 bits), falling back to schoolbook below.
    pub(super) fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self { limbs: Vec::new() };
        }
        if self.limbs.len().min(other.limbs.len()) <= 32 {
            return self.mul_schoolbook(other);
        }
        let m = self.limbs.len().max(other.limbs.len()).div_ceil(2);
        let a_split = m.min(self.limbs.len());
        let b_split = m.min(other.limbs.len());
        let a0 = Self::from_limbs(&self.limbs[..a_split]);
        let a1 = Self::from_limbs(&self.limbs[a_split..]);
        let b0 = Self::from_limbs(&other.limbs[..b_split]);
        let b1 = Self::from_limbs(&other.limbs[b_split..]);

        let z0 = a0.mul(&b0);
        let z2 = a1.mul(&b1);
        let z1 = a0.add(&a1).mul(&b0.add(&b1)).sub(&z0).sub(&z2);

        let mut out = vec![0u32; self.limbs.len() + other.limbs.len() + 2];
        out[..z0.limbs.len()].copy_from_slice(&z0.limbs);
        for (src, shift) in [(&z1.limbs, m), (&z2.limbs, 2 * m)] {
            let mut carry = 0u64;
            for (i, &limb) in src.iter().enumerate() {
                let sum = u64::from(out[shift + i]) + u64::from(limb) + carry;
                out[shift + i] = sum as u32;
                carry = sum >> 32;
            }
            let mut pos = shift + src.len();
            while carry != 0 {
                let sum = u64::from(out[pos]) + carry;
                out[pos] = sum as u32;
                carry = sum >> 32;
                pos += 1;
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn shl1_add_bit(&mut self, bit: bool) {
        let mut carry = u32::from(bit);
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
        self.trim();
    }

    fn shl_bits(&self, bits: usize) -> Self {
        if self.is_zero() || bits == 0 {
            return self.clone();
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        let mut limbs = vec![0u32; word_shift + self.limbs.len() + usize::from(bit_shift > 0)];
        if bit_shift == 0 {
            limbs[word_shift..word_shift + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u32;
            for (i, &limb) in self.limbs.iter().enumerate() {
                limbs[word_shift + i] = (limb << bit_shift) | carry;
                carry = limb >> (32 - bit_shift);
            }
            limbs[word_shift + self.limbs.len()] = carry;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    pub(super) fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (Self { limbs: Vec::new() }, Self { limbs: Vec::new() });
        }
        if self.cmp(divisor) == std::cmp::Ordering::Less {
            return (Self { limbs: Vec::new() }, self.clone());
        }
        if divisor.limbs.len() == 1 {
            let d = u64::from(divisor.limbs[0]);
            let mut q_limbs = vec![0u32; self.limbs.len()];
            let mut rem = 0u64;
            for i in (0..self.limbs.len()).rev() {
                let cur = (rem << 32) | u64::from(self.limbs[i]);
                q_limbs[i] = (cur / d) as u32;
                rem = cur % d;
            }
            let mut q = Self { limbs: q_limbs };
            q.trim();
            return (q, Self::from_u64(rem));
        }

        // Knuth Algorithm D (base 2^32) for O(m*n) multi-limb division.
        let m = self.limbs.len();
        let n = divisor.limbs.len();
        let shift = divisor.limbs[n - 1].leading_zeros() as usize;
        let mut un = self.shl_bits(shift);
        un.limbs.resize(m + 1, 0);
        let vn = divisor.shl_bits(shift);

        let b = 1u128 << 32;
        let vn1 = u128::from(vn.limbs[n - 1]);
        let vn2 = u128::from(vn.limbs[n - 2]);
        let mut q_limbs = vec![0u32; m - n + 1];

        for j in (0..=m - n).rev() {
            let u2 = u128::from(un.limbs[j + n]);
            let u1 = u128::from(un.limbs[j + n - 1]);
            let u0 = u128::from(un.limbs[j + n - 2]);
            let num = (u2 << 32) | u1;
            let mut qhat = num / vn1;
            let mut rhat = num % vn1;
            while qhat >= b || qhat * vn2 > (rhat << 32) | u0 {
                qhat -= 1;
                rhat += vn1;
                if rhat >= b && qhat < b {
                    break;
                }
            }

            let qh = qhat as u64;
            let mut borrow: i128 = 0;
            for i in 0..n {
                let prod = u128::from(qh) * u128::from(vn.limbs[i]);
                let lo = (prod & 0xffff_ffff) as i128;
                let hi = (prod >> 32) as i128;
                let sub = i128::from(un.limbs[j + i]) - lo - borrow;
                un.limbs[j + i] = sub.rem_euclid(1 << 32) as u32;
                borrow = hi - sub.div_euclid(1 << 32);
            }
            let sub_top = i128::from(un.limbs[j + n]) - borrow;
            un.limbs[j + n] = sub_top as u32;
            if sub_top < 0 {
                qhat -= 1;
                let mut carry = 0u64;
                for i in 0..n {
                    let sum = u64::from(un.limbs[j + i]) + u64::from(vn.limbs[i]) + carry;
                    un.limbs[j + i] = sum as u32;
                    carry = sum >> 32;
                }
                un.limbs[j + n] = un.limbs[j + n].wrapping_add(carry as u32);
            }
            q_limbs[j] = qhat as u32;
        }

        let mut q = Self { limbs: q_limbs };
        q.trim();
        un.trim();
        un.shr(shift);
        (q, un)
    }

    pub(super) fn rem(&self, divisor: &Self) -> Self {
        self.div_rem(divisor).1
    }

    fn mod64(&self, m: u64) -> u64 {
        let mut rem = 0u128;
        let m128 = u128::from(m);
        for &limb in self.limbs.iter().rev() {
            rem = ((rem << 32) | u128::from(limb)) % m128;
        }
        rem as u64
    }

    fn trailing_zeros(&self) -> usize {
        for (i, &limb) in self.limbs.iter().enumerate() {
            if limb != 0 {
                return i * 32 + limb.trailing_zeros() as usize;
            }
        }
        0
    }

    fn shr(&mut self, bits: usize) {
        if bits == 0 || self.is_zero() {
            return;
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        if word_shift >= self.limbs.len() {
            self.limbs.clear();
            return;
        }
        if word_shift > 0 {
            self.limbs.drain(0..word_shift);
        }
        if bit_shift > 0 {
            let mut carry = 0u32;
            for limb in self.limbs.iter_mut().rev() {
                let next_carry = *limb << (32 - bit_shift);
                *limb = (*limb >> bit_shift) | carry;
                carry = next_carry;
            }
        }
        self.trim();
    }

    /// Binary GCD (Stein's algorithm) for multi-limb integers.
    pub(super) fn gcd(&self, other: &Self) -> Self {
        let mut a = self.clone();
        let mut b = other.clone();
        if a.is_zero() {
            return b;
        }
        if b.is_zero() {
            return a;
        }
        let shift = a.trailing_zeros().min(b.trailing_zeros());
        a.shr(a.trailing_zeros());
        loop {
            b.shr(b.trailing_zeros());
            if a.cmp(&b) == std::cmp::Ordering::Greater {
                std::mem::swap(&mut a, &mut b);
            }
            b = b.sub(&a);
            if b.is_zero() {
                break;
            }
        }
        for _ in 0..shift {
            a.shl1_add_bit(false);
        }
        a
    }

    /// Fast Newton-Raphson integer square root: `floor(sqrt(self))`.
    pub(super) fn isqrt_fast(&self) -> Self {
        if self.is_zero() {
            return Self::from_u64(0);
        }
        let bits = self.bit_len();
        let u64_isqrt = |n: u64| -> u64 {
            if n < 2 {
                return n;
            }
            let mut x = 1u64 << (64 - n.leading_zeros()).div_ceil(2);
            loop {
                let next = (x + n / x) >> 1;
                if next >= x {
                    return x;
                }
                x = next;
            }
        };
        if bits <= 64 {
            let mut v = u64::from(self.limbs[0]);
            if self.limbs.len() > 1 {
                v |= u64::from(self.limbs[1]) << 32;
            }
            return Self::from_u64(u64_isqrt(v));
        }

        // Shift right by an even number of bits so the top fits in u64, giving >= 31 exact bits.
        let s = bits.saturating_sub(64).div_ceil(2);
        let mut top = self.clone();
        top.shr(2 * s);
        let mut top_u64 = u64::from(*top.limbs.first().unwrap_or(&0));
        if top.limbs.len() > 1 {
            top_u64 |= u64::from(top.limbs[1]) << 32;
        }
        // Strict upper bound >= floor(sqrt(self)) ensures monotonic downward convergence.
        let mut x = Self::from_u64(u64_isqrt(top_u64) + 1).shl_bits(s);
        loop {
            let (q, _) = self.div_rem(&x);
            let mut next = x.add(&q);
            next.shr(1);
            if next.cmp(&x) != std::cmp::Ordering::Less {
                return x;
            }
            x = next;
        }
    }

    pub(super) fn is_perfect_square_fast(&self) -> bool {
        if self.is_zero() {
            return true;
        }
        let r64 = self.mod64(64);
        if !matches!(r64, 0 | 1 | 4 | 9 | 16 | 17 | 25 | 33 | 36 | 41 | 49 | 57) {
            return false;
        }
        // Combined small-prime quadratic-residue filter (~99.9% instant rejection in O(limbs)).
        let r9 = self.mod64(9);
        if !matches!(r9, 0 | 1 | 4 | 7) {
            return false;
        }
        let r5 = self.mod64(5);
        if !matches!(r5, 0 | 1 | 4) {
            return false;
        }
        let r7 = self.mod64(7);
        if !matches!(r7, 0 | 1 | 2 | 4) {
            return false;
        }
        let r11 = self.mod64(11);
        if !matches!(r11, 0 | 1 | 3 | 4 | 5 | 9) {
            return false;
        }
        let r13 = self.mod64(13);
        if !matches!(r13, 0 | 1 | 3 | 4 | 9 | 10 | 12) {
            return false;
        }
        let s = self.isqrt_fast();
        s.mul(&s) == *self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bignat_div_rem_matches_invariant_across_edge_cases() {
        let cases: Vec<(Vec<u32>, Vec<u32>)> = vec![
            (vec![0], vec![1]),
            (vec![12345], vec![67]),
            (vec![0xffff_ffff, 0xffff_ffff], vec![0xffff_ffff]),
            // Trigger qhat == B / add-back edge cases in Knuth Algorithm D
            (vec![1, 0, 0xffff_ffff], vec![2, 0xffff_ffff]),
            (vec![0, 0, 0x8000_0000], vec![0xffff_ffff, 0x7fff_ffff]),
            (
                vec![0xdead_beef, 0xcafe_babe, 0x1234_5678, 0x9abc_def0],
                vec![0x1111_2222, 0x3333_4444],
            ),
            (vec![1, 2, 3, 4, 5, 6, 7], vec![8, 9, 10]),
            (
                vec![0xffff_ffff; 16],
                vec![0xffff_fffe, 0xffff_ffff, 0x0000_0001],
            ),
        ];
        for (a_limbs, b_limbs) in cases {
            let mut a = BigNat { limbs: a_limbs };
            a.trim();
            let mut b = BigNat { limbs: b_limbs };
            b.trim();
            let (q, r) = a.div_rem(&b);
            assert_eq!(
                r.cmp(&b),
                std::cmp::Ordering::Less,
                "remainder must be < divisor"
            );
            assert_eq!(q.mul(&b).add(&r), a, "q*b + r must equal a");
        }
    }

    #[test]
    fn bignat_isqrt_fast_exact_across_small_and_large_inputs() {
        for n in 0u64..=1000 {
            let bn = BigNat::from_u64(n);
            let s = bn.isqrt_fast();
            let s_sq = s.mul(&s);
            let s1 = s.add(&BigNat::from_u64(1));
            assert!(s_sq.cmp(&bn) != std::cmp::Ordering::Greater, "s^2 <= {n}");
            assert!(
                s1.mul(&s1).cmp(&bn) == std::cmp::Ordering::Greater,
                "(s+1)^2 > {n}"
            );
        }
        // Large 1024-bit and 2048-bit square & near-square checks
        let big = BigNat {
            limbs: vec![0xdead_beef; 32],
        };
        let sq = big.mul(&big);
        assert_eq!(sq.isqrt_fast(), big);
        let sq_minus_1 = sq.sub(&BigNat::from_u64(1));
        assert_eq!(sq_minus_1.isqrt_fast(), big.sub(&BigNat::from_u64(1)));
        let sq_plus_1 = sq.add(&BigNat::from_u64(1));
        assert_eq!(sq_plus_1.isqrt_fast(), big);
    }

    #[test]
    fn bignat_karatsuba_mul_matches_schoolbook() {
        for (la, lb) in [(33, 33), (35, 90), (96, 40), (128, 128)] {
            let a = BigNat {
                limbs: (0..la)
                    .map(|i| (i as u32).wrapping_mul(0x9e37_79b9) ^ 0xdead_beef)
                    .collect(),
            };
            let b = BigNat {
                limbs: (0..lb)
                    .map(|i| (i as u32).wrapping_mul(0x85eb_ca6b) ^ 0xcafe_babe)
                    .collect(),
            };
            assert_eq!(
                a.mul(&b),
                a.mul_schoolbook(&b),
                "mismatch for {la}x{lb}"
            );
        }
    }
}
