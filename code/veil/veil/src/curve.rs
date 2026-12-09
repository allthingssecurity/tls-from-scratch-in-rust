//! Elliptic curves y^2 = x^3 + a*x + b on a clock of p hours, with numbers
//! of any size: chapter 7's tiny curve on the 17-hour clock, P-256 and
//! P-384 are this one piece of code with three sets of numbers. The rules
//! for adding points are chapter 7's (SEC 1 v2, section 2.2.1).

use crate::bignum::Big;
use std::fmt;

/// A point of the curve, or the zero point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Point {
    Zero,
    At(Big, Big),
}

/// A curve and its starting point G, which walks a clock of n points.
#[derive(Clone, Debug)]
pub struct Curve {
    pub name: &'static str,
    pub p: Big,
    pub a: Big,
    pub b: Big,
    pub g: Point,
    pub n: Big,
    /// Bytes in one coordinate: 32 for P-256, 48 for P-384.
    pub size: usize,
}

/// Bytes that are not a point of this curve.
#[derive(Debug, PartialEq, Eq)]
pub struct NotOnCurve;

impl fmt::Display for NotOnCurve {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("not a point of the curve")
    }
}

fn hex(s: &str) -> Big {
    Big::from_hex(s).expect("the standard's digits")
}

impl Curve {
    fn new(name: &'static str, nums: [&str; 6]) -> Curve {
        let [p, a, b, gx, gy, n] = nums.map(hex);
        let size = p.bits().div_ceil(8);
        let g = Point::At(gx, gy);
        Curve {
            name,
            p,
            a,
            b,
            g,
            n,
            size,
        }
    }

    /// Chapter 7's curve: y^2 = x^3 + 2x + 2 on the 17-hour clock, from
    /// G = (5, 1), whose multiples come back to zero after 19.
    pub fn tiny() -> Curve {
        Curve::new("tiny", ["11", "2", "2", "5", "1", "13"])
    }

    /// NIST SP 800-186, 3.2.1.3 (SEC 2 calls it secp256r1).
    pub fn p256() -> Curve {
        Curve::new(
            "P-256",
            [
                "ffffffff00000001000000000000000000000000ffffffffffffffff\
                 ffffffff",
                "ffffffff00000001000000000000000000000000ffffffffffffffff\
                 fffffffc",
                "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e\
                 27d2604b",
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945\
                 d898c296",
                "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb64068\
                 37bf51f5",
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2\
                 fc632551",
            ],
        )
    }

    /// NIST SP 800-186, 3.2.1.4 (SEC 2 calls it secp384r1).
    pub fn p384() -> Curve {
        Curve::new(
            "P-384",
            [
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                 fffffffeffffffff0000000000000000ffffffff",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                 fffffffeffffffff0000000000000000fffffffc",
                "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f\
                 5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e0\
                 82542a385502f25dbf55296c3a545e3872760ab7",
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113\
                 b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81\
                 f4372ddf581a0db248b0a77aecec196accc52973",
            ],
        )
    }

    /// "P-256" or "P-384", as openssl prints them.
    pub fn by_name(name: &str) -> Option<Curve> {
        match name {
            "P-256" => Some(Curve::p256()),
            "P-384" => Some(Curve::p384()),
            _ => None,
        }
    }

    // Arithmetic on the p-hour clock. Every number is kept below p.
    fn add_f(&self, x: &Big, y: &Big) -> Big {
        let s = x.add(y);
        s.sub(&self.p).unwrap_or(s)
    }
    fn sub_f(&self, x: &Big, y: &Big) -> Big {
        self.add_f(x, &self.p.sub(y).expect("y is below p"))
    }
    fn mul_f(&self, x: &Big, y: &Big) -> Big {
        x.mul(y).rem(&self.p).expect("p is not zero")
    }

    /// Chapter 7's inverse: on a clock of prime size p, x^(p-1) is 1, so
    /// x^(p-2) is the number that multiplies with x to give 1.
    pub fn inverse(&self, x: &Big) -> Big {
        let two = Big::from_u64(2);
        let e = self.p.sub(&two).expect("p is at least 3");
        x.modpow(&e, &self.p).expect("p is not zero")
    }

    /// Does the point fit y^2 = x^3 + ax + b on the clock?
    pub fn contains(&self, pt: &Point) -> bool {
        let Point::At(x, y) = pt else { return true };
        if *x >= self.p || *y >= self.p {
            return false;
        }
        let x3 = self.mul_f(&self.mul_f(x, x), x);
        let right =
            self.add_f(&self.add_f(&x3, &self.mul_f(&self.a, x)), &self.b);
        self.mul_f(y, y) == right
    }

    /// The point as bytes: 04, then x, then y, each `size` bytes long
    /// (SEC 1 v2, 2.3.3, "uncompressed").
    pub fn encode(&self, pt: &Point) -> Vec<u8> {
        let Point::At(x, y) = pt else { return vec![0] };
        let mut out = vec![0x04];
        out.extend(x.to_be_bytes(self.size).expect("x is below p"));
        out.extend(y.to_be_bytes(self.size).expect("y is below p"));
        out
    }

    /// The reverse of `encode`, refusing bytes that are not a point.
    pub fn decode(&self, bytes: &[u8]) -> Result<Point, NotOnCurve> {
        if bytes.len() != 1 + 2 * self.size || bytes[0] != 0x04 {
            return Err(NotOnCurve);
        }
        let (x, y) = bytes[1..].split_at(self.size);
        let pt = Point::At(Big::from_be_bytes(x), Big::from_be_bytes(y));
        if self.contains(&pt) {
            Ok(pt)
        } else {
            Err(NotOnCurve)
        }
    }
}

/// A point carried as a fraction: x = X / Z^2 and y = Y / Z^3. Adding
/// points this way needs no division, so no inverse, until the very end
/// (Cohen, Miyaji and Ono, 1998). Z = 0 is the zero point.
#[derive(Clone)]
struct Frac {
    x: Big,
    y: Big,
    z: Big,
}

impl Curve {
    fn frac_of(&self, pt: &Point) -> Frac {
        match pt {
            Point::Zero => Frac {
                x: Big::from_u64(1),
                y: Big::from_u64(1),
                z: Big::zero(),
            },
            Point::At(x, y) => Frac {
                x: x.clone(),
                y: y.clone(),
                z: Big::from_u64(1),
            },
        }
    }

    /// The one division: Z's inverse turns the fraction into a point.
    fn point_of(&self, f: &Frac) -> Point {
        if f.z.is_zero() {
            return Point::Zero;
        }
        let zi = self.inverse(&f.z);
        let zi2 = self.mul_f(&zi, &zi);
        let x = self.mul_f(&f.x, &zi2);
        let y = self.mul_f(&f.y, &self.mul_f(&zi2, &zi));
        Point::At(x, y)
    }

    /// Doubling: chapter 7's tangent, slope (3x^2 + a) / 2y, with the
    /// division left in Z.
    fn double_frac(&self, f: &Frac) -> Frac {
        if f.z.is_zero() || f.y.is_zero() {
            return self.frac_of(&Point::Zero); // a vertical tangent
        }
        let yy = self.mul_f(&f.y, &f.y);
        let zz = self.mul_f(&f.z, &f.z);
        let xx = self.mul_f(&f.x, &f.x);
        let s = self.mul_f(&Big::from_u64(4), &self.mul_f(&f.x, &yy));
        let az4 = self.mul_f(&self.a, &self.mul_f(&zz, &zz));
        let m = self.add_f(&self.mul_f(&Big::from_u64(3), &xx), &az4);
        let x3 = self.sub_f(&self.mul_f(&m, &m), &self.add_f(&s, &s));
        let y4_8 = self.mul_f(&Big::from_u64(8), &self.mul_f(&yy, &yy));
        let y3 = self.sub_f(&self.mul_f(&m, &self.sub_f(&s, &x3)), &y4_8);
        let z3 = self.mul_f(&Big::from_u64(2), &self.mul_f(&f.y, &f.z));
        Frac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Adding two points: chapter 7's chord, slope (y2 - y1) / (x2 - x1),
    /// with both fractions brought to a common denominator first.
    fn add_frac(&self, f1: &Frac, f2: &Frac) -> Frac {
        if f1.z.is_zero() {
            return f2.clone();
        }
        if f2.z.is_zero() {
            return f1.clone();
        }
        let z1z1 = self.mul_f(&f1.z, &f1.z);
        let z2z2 = self.mul_f(&f2.z, &f2.z);
        let u1 = self.mul_f(&f1.x, &z2z2);
        let u2 = self.mul_f(&f2.x, &z1z1);
        let s1 = self.mul_f(&f1.y, &self.mul_f(&f2.z, &z2z2));
        let s2 = self.mul_f(&f2.y, &self.mul_f(&f1.z, &z1z1));
        let h = self.sub_f(&u2, &u1); // x2 - x1, over a denominator
        let r = self.sub_f(&s2, &s1); // y2 - y1, over a denominator
        if h.is_zero() {
            // the same x: the same point (double it), or its mirror image
            return if r.is_zero() {
                self.double_frac(f1)
            } else {
                self.frac_of(&Point::Zero)
            };
        }
        let hh = self.mul_f(&h, &h);
        let hhh = self.mul_f(&hh, &h);
        let u1hh = self.mul_f(&u1, &hh);
        let x3 = self.sub_f(
            &self.sub_f(&self.mul_f(&r, &r), &hhh),
            &self.add_f(&u1hh, &u1hh),
        );
        let y3 = self.sub_f(
            &self.mul_f(&r, &self.sub_f(&u1hh, &x3)),
            &self.mul_f(&s1, &hhh),
        );
        let z3 = self.mul_f(&h, &self.mul_f(&f1.z, &f2.z));
        Frac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// One point plus another.
    pub fn add(&self, one: &Point, two: &Point) -> Point {
        self.point_of(&self.add_frac(&self.frac_of(one), &self.frac_of(two)))
    }

    /// `k` times the point: chapter 7's double-and-add, one doubling per
    /// bit of k and one addition per 1 bit, so its time follows the bits
    /// of k, unlike chapter 7's ladder.
    pub fn mul(&self, k: &Big, pt: &Point) -> Point {
        let base = self.frac_of(pt);
        let mut acc = self.frac_of(&Point::Zero);
        for i in (0..k.bits()).rev() {
            acc = self.double_frac(&acc);
            if k.bit(i) {
                acc = self.add_frac(&acc, &base);
            }
        }
        self.point_of(&acc)
    }
}

impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Point::Zero => write!(f, "zero"),
            Point::At(x, y) => write!(f, "({}, {})", x.to_dec(), y.to_dec()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(x: u64, y: u64) -> Point {
        Point::At(Big::from_u64(x), Big::from_u64(y))
    }

    #[test]
    fn tiny_curve_is_chapter_7s() {
        // chapter 7: 2G = (6, 3), 3G = (10, 6), 18G = (5, 16), 19G = zero
        let c = Curve::tiny();
        assert_eq!(c.add(&c.g, &c.g), at(6, 3));
        assert_eq!(c.add(&c.g, &at(6, 3)), at(10, 6));
        let walk = [
            (5, 1),
            (6, 3),
            (10, 6),
            (3, 1),
            (9, 16),
            (16, 13),
            (0, 6),
            (13, 7),
            (7, 6),
            (7, 11),
            (13, 10),
            (0, 11),
            (16, 4),
            (9, 1),
            (3, 16),
            (10, 11),
            (6, 14),
            (5, 16),
        ];
        for (i, (x, y)) in walk.iter().enumerate() {
            let k = Big::from_u64(i as u64 + 1);
            assert_eq!(c.mul(&k, &c.g), at(*x, *y));
        }
        assert_eq!(c.mul(&c.n, &c.g), Point::Zero);
    }

    #[test]
    fn real_curves_close_after_n() {
        // G is on the curve, and n * G is zero (SP 800-186, 3.2.1)
        for c in [Curve::p256(), Curve::p384()] {
            assert!(c.contains(&c.g));
            assert_eq!(c.mul(&c.n, &c.g), Point::Zero);
            let two_g = c.add(&c.g, &c.g);
            assert_eq!(c.mul(&Big::from_u64(2), &c.g), two_g);
            assert_eq!(c.decode(&c.encode(&two_g)), Ok(two_g));
        }
    }
}
