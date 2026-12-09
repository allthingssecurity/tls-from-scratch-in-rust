//! Whole numbers of any size, for the 2048-bit clock of Diffie-Hellman.
//! A number is a list of 64-bit limbs, the lowest first: the digits of a
//! number written in base 2^64. Every operation is school arithmetic,
//! done one limb at a time (HAC, chapter 14).

use std::cmp::Ordering;
use std::fmt;

/// A whole number, zero or more. `limbs[0]` holds the lowest 64 bits; there
/// is never a zero limb at the top, so zero is the empty list.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Big {
    limbs: Vec<u64>,
}

/// A number that could not be read.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "not a number: {:?}", self.0)
    }
}

impl Big {
    /// The number whose limbs these are, lowest first.
    pub fn from_limbs(mut limbs: Vec<u64>) -> Big {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Big { limbs }
    }

    /// The limbs, lowest first.
    pub fn limbs(&self) -> &[u64] {
        &self.limbs
    }

    pub fn zero() -> Big {
        Big { limbs: Vec::new() }
    }

    pub fn from_u64(n: u64) -> Big {
        Big::from_limbs(vec![n])
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// How many bits the number needs: 0 for zero, 5 for 23 (10111).
    pub fn bits(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(top) => 64 * self.limbs.len() - top.leading_zeros() as usize,
        }
    }

    /// Bit `i`, counting from the lowest bit, 0.
    pub fn bit(&self, i: usize) -> bool {
        let limb = self.limbs.get(i / 64).copied().unwrap_or(0);
        (limb >> (i % 64)) & 1 == 1
    }

    /// Limb `i`, or 0 above the top.
    fn limb(&self, i: usize) -> u64 {
        self.limbs.get(i).copied().unwrap_or(0)
    }

    /// Bytes, most significant first, as standards and openssl write them.
    pub fn from_be_bytes(bytes: &[u8]) -> Big {
        let limbs = bytes
            .rchunks(8)
            .map(|chunk| {
                chunk.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
            })
            .collect();
        Big::from_limbs(limbs)
    }

    /// The number as exactly `len` bytes, most significant first, with
    /// zeros in front; `None` if it does not fit.
    pub fn to_be_bytes(&self, len: usize) -> Option<Vec<u8>> {
        if self.bits() > 8 * len {
            return None;
        }
        let byte = |i: usize| (self.limb(i / 8) >> (8 * (i % 8))) as u8;
        Some((0..len).rev().map(byte).collect())
    }

    /// Hexadecimal digits, any number of them (spaces and colons ignored).
    pub fn from_hex(s: &str) -> Result<Big, ParseError> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(|b| !matches!(b, b' ' | b':' | b'\n'))
            .map(|b| (b as char).to_digit(16).map(|d| d as u8))
            .collect::<Option<_>>()
            .ok_or_else(|| ParseError(s.to_string()))?;
        if digits.is_empty() {
            return Err(ParseError(s.to_string()));
        }
        let limbs = digits
            .rchunks(16)
            .map(|c| c.iter().fold(0u64, |acc, &d| (acc << 4) | u64::from(d)))
            .collect();
        Ok(Big::from_limbs(limbs))
    }

    /// Lowercase hexadecimal, no leading zeros ("0" for zero).
    pub fn to_hex(&self) -> String {
        let Some((top, rest)) = self.limbs.split_last() else {
            return "0".to_string();
        };
        let mut s = format!("{top:x}");
        for limb in rest.iter().rev() {
            s += &format!("{limb:016x}");
        }
        s
    }

    /// Decimal digits, or hexadecimal after `0x`.
    pub fn parse(s: &str) -> Result<Big, ParseError> {
        if let Some(hex) = s.strip_prefix("0x") {
            return Big::from_hex(hex);
        }
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParseError(s.to_string()));
        }
        let ten = Big::from_u64(10);
        Ok(s.bytes().fold(Big::zero(), |acc, d| {
            acc.mul(&ten).add(&Big::from_u64(u64::from(d - b'0')))
        }))
    }

    /// Decimal digits, by dividing by 10^19 (the largest power of ten in a
    /// limb) again and again and keeping the remainders.
    pub fn to_dec(&self) -> String {
        const TEN19: u64 = 10_000_000_000_000_000_000;
        let mut parts = Vec::new();
        let mut n = self.clone();
        while !n.is_zero() {
            let (q, r) = n.divrem_limb(TEN19);
            parts.push(r);
            n = q;
        }
        let Some((top, rest)) = parts.split_last() else {
            return "0".to_string();
        };
        let mut s = top.to_string();
        for part in rest.iter().rev() {
            s += &format!("{part:019}");
        }
        s
    }

    /// `self + other`, one limb at a time, carrying as in school.
    pub fn add(&self, other: &Big) -> Big {
        let n = self.limbs.len().max(other.limbs.len());
        let mut sum = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            // two limbs and a carry fit in 65 bits, so in a u128
            let s =
                self.limb(i) as u128 + other.limb(i) as u128 + carry as u128;
            sum.push(s as u64); // the low 64 bits stay here
            carry = (s >> 64) as u64; // the rest carries to the next limb
        }
        sum.push(carry);
        Big::from_limbs(sum)
    }

    /// `self - other`, borrowing as in school; `None` if `other` is larger.
    pub fn sub(&self, other: &Big) -> Option<Big> {
        if *self < *other {
            return None;
        }
        let mut diff = Vec::with_capacity(self.limbs.len());
        let mut borrow = false;
        for (i, &limb) in self.limbs.iter().enumerate() {
            let (d, b1) = limb.overflowing_sub(other.limb(i));
            let (d, b2) = d.overflowing_sub(borrow as u64);
            diff.push(d);
            borrow = b1 || b2;
        }
        Some(Big::from_limbs(diff))
    }

    /// `self * other`: school long multiplication, one limb of `self`
    /// times every limb of `other`, each row shifted one limb further.
    pub fn mul(&self, other: &Big) -> Big {
        let mut out = vec![0u64; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                // HAC 14.12: a * b + out + carry < 2^128, so a u128 holds it
                let t = a as u128 * b as u128 + out[i + j] as u128;
                let t = t + carry as u128;
                out[i + j] = t as u64;
                carry = (t >> 64) as u64;
            }
            out[i + other.limbs.len()] = carry;
        }
        Big::from_limbs(out)
    }

    /// The number shifted left by `s` bits (times 2^s), `s` below 64.
    fn shl_bits(&self, s: u32) -> Big {
        if s == 0 {
            return self.clone();
        }
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut spill = 0u64;
        for &limb in &self.limbs {
            out.push((limb << s) | spill);
            spill = limb >> (64 - s);
        }
        out.push(spill);
        Big::from_limbs(out)
    }

    /// The number shifted right by `s` bits (divided by 2^s), `s` below 64.
    fn shr_bits(&self, s: u32) -> Big {
        if s == 0 {
            return self.clone();
        }
        let out = (0..self.limbs.len())
            .map(|i| (self.limbs[i] >> s) | (self.limb(i + 1) << (64 - s)))
            .collect();
        Big::from_limbs(out)
    }

    /// Divide by a one-limb number: school short division.
    fn divrem_limb(&self, d: u64) -> (Big, u64) {
        let mut q = vec![0u64; self.limbs.len()];
        let mut r = 0u128;
        for i in (0..self.limbs.len()).rev() {
            let cur = (r << 64) | self.limbs[i] as u128;
            q[i] = (cur / d as u128) as u64;
            r = cur % d as u128;
        }
        (Big::from_limbs(q), r as u64)
    }

    /// `self * d` for a one-limb `d`: a guessed quotient limb, tried.
    fn mul_limb(&self, d: u64) -> Big {
        self.mul(&Big::from_u64(d))
    }

    /// The number times 2^64, plus `low`: "bring down the next digit".
    fn bring_down(&self, low: u64) -> Big {
        let mut limbs = Vec::with_capacity(self.limbs.len() + 1);
        limbs.push(low);
        limbs.extend_from_slice(&self.limbs);
        Big::from_limbs(limbs)
    }

    /// Quotient and remainder of `self / d`: school long division, one limb
    /// at a time (Knuth, TAOCP vol. 2, 4.3.1, Algorithm D, without its
    /// refinements). `None` when `d` is zero.
    pub fn divrem(&self, d: &Big) -> Option<(Big, Big)> {
        let top = *d.limbs.last()?;
        if d.limbs.len() == 1 {
            let (q, r) = self.divrem_limb(top);
            return Some((q, Big::from_u64(r)));
        }
        // Scale both so the divisor's top limb has its top bit set: then a
        // guess from the top limbs is never more than 2 too big (HAC 14.23).
        let s = top.leading_zeros();
        let (u, v) = (self.shl_bits(s), d.shl_bits(s));
        let n = v.limbs.len();
        let v_top = v.limbs[n - 1] as u128;
        let mut q = vec![0u64; u.limbs.len()];
        let mut r = Big::zero();
        for i in (0..u.limbs.len()).rev() {
            r = r.bring_down(u.limbs[i]);
            if r < v {
                continue; // this quotient limb is 0
            }
            // Guess: the remainder's top two limbs over the divisor's top.
            let r_top = (r.limb(n) as u128) << 64 | r.limb(n - 1) as u128;
            let mut guess = (r_top / v_top).min(u64::MAX as u128) as u64;
            let mut t = v.mul_limb(guess);
            while t > r {
                guess -= 1; // too big: at most twice
                t = t.sub(&v)?;
            }
            r = r.sub(&t)?;
            q[i] = guess;
        }
        Some((Big::from_limbs(q), r.shr_bits(s)))
    }

    /// The remainder of `self / m`: the hour on a clock of `m` hours.
    pub fn rem(&self, m: &Big) -> Option<Big> {
        if self < m {
            return Some(self.clone());
        }
        Some(self.divrem(m)?.1)
    }

    /// `self ^ exp mod m` by square-and-multiply: for each bit of `exp`,
    /// from the top, square; if the bit is 1, multiply by the base too.
    /// Reducing after every step keeps every number below `m`.
    /// `None` when `m` is zero.
    pub fn modpow(&self, exp: &Big, m: &Big) -> Option<Big> {
        let base = self.rem(m)?;
        let mut acc = Big::from_u64(1).rem(m)?;
        for i in (0..exp.bits()).rev() {
            acc = acc.mul(&acc).rem(m)?;
            if exp.bit(i) {
                acc = acc.mul(&base).rem(m)?;
            }
        }
        Some(acc)
    }
}

impl Ord for Big {
    /// Compare as numbers: more limbs is larger; else the top limb that
    /// differs decides, as with digits on paper.
    fn cmp(&self, other: &Big) -> Ordering {
        self.limbs
            .len()
            .cmp(&other.limbs.len())
            .then_with(|| self.limbs.iter().rev().cmp(other.limbs.iter().rev()))
    }
}

impl PartialOrd for Big {
    fn partial_cmp(&self, other: &Big) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn big(s: &str) -> Big {
        Big::parse(s).unwrap()
    }

    #[test]
    fn carry_like_school() {
        // 58 + 67 = 125 carries twice; so does (2^64 - 1) + 1 = 2^64
        assert_eq!(big("58").add(&big("67")), big("125"));
        let max = Big::from_u64(u64::MAX);
        assert_eq!(max.add(&big("1")).limbs(), &[0, 1]);
        assert_eq!(max.add(&big("1")).sub(&big("1")), Some(max));
    }

    #[test]
    fn like_twelve_times_thirteen() {
        // 12 * 13 = 156 in decimal; with limbs as digits, [2, 1] * [3, 1]
        // (2^64 + 2 times 2^64 + 3) is [6, 5, 1]
        let a = Big::from_limbs(vec![2, 1]);
        let b = Big::from_limbs(vec![3, 1]);
        assert_eq!(a.mul(&b).limbs(), &[6, 5, 1]);
        // 9 * 9 = 81: the largest digit squared; (2^64-1)^2 = [1, 2^64-2]
        let max = Big::from_u64(u64::MAX);
        assert_eq!(max.mul(&max).limbs(), &[1, u64::MAX - 1]);
    }

    #[test]
    fn long_division_like_school() {
        // HAC example 14.24: 73418 = 267 * 274 + 260
        let (q, r) = big("73418").divrem(&big("267")).unwrap();
        assert_eq!((q, r), (big("274"), big("260")));
        // 2^128 + 5 over 2^64 + 1: several limbs on both sides
        let (q, r) = big("340282366920938463463374607431768211461")
            .divrem(&big("18446744073709551617"))
            .unwrap();
        assert_eq!(q, big("18446744073709551615"));
        assert_eq!(r, big("6"));
        assert_eq!(big("5").divrem(&Big::zero()), None);
    }

    #[test]
    fn tiny_clock_powers() {
        // 5^13 mod 23 = 21, and every power of 5 on the 23-hour clock
        let (p, g) = (big("23"), big("5"));
        assert_eq!(g.modpow(&big("13"), &p), Some(big("21")));
        let walk = [5, 2, 10, 4, 20, 8, 17, 16, 11, 9, 22];
        for (i, want) in walk.iter().enumerate() {
            let x = Big::from_u64(i as u64 + 1);
            assert_eq!(g.modpow(&x, &p), Some(Big::from_u64(*want)));
        }
    }

    #[test]
    fn text_forms() {
        let n = big("0x1f00000000000000000000000000000001");
        assert_eq!(n.to_hex(), "1f00000000000000000000000000000001");
        assert_eq!(big(&n.to_dec()), n);
        assert_eq!(Big::zero().to_dec(), "0");
        assert_eq!(
            Big::from_be_bytes(&[1, 0, 0, 0, 0, 0, 0, 0, 2]).limbs(),
            &[2, 1]
        );
        assert_eq!(big("258").to_be_bytes(3), Some(vec![0, 1, 2]));
        assert_eq!(big("258").to_be_bytes(1), None);
        assert!(Big::parse("12a").is_err());
    }
}
