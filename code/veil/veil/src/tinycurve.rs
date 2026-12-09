//! Elliptic curves on a small clock, small enough to check by hand:
//! the points (x, y) with y^2 = x^3 + a*x + b, every number kept on the
//! p-hour clock. Chapter 7's example is y^2 = x^3 + 2x + 2 on the
//! 17-hour clock. The rules for adding points are SEC 1 v2, section 2.2.1.
//! For learning only: the numbers must stay small (p below 2^20).

/// A point of the curve, or the zero point: the one extra point that
/// changes nothing when added, as 0 does to a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    Zero,
    At(u64, u64),
}

use Point::{At, Zero};

/// The curve y^2 = x^3 + a*x + b on the clock of `p` hours (a prime).
pub struct Curve {
    pub a: u64,
    pub b: u64,
    pub p: u64,
}

/// `n^e` on the clock of `m` hours, by square-and-multiply.
pub fn pow(n: u64, e: u64, m: u64) -> u64 {
    let mut result = 1;
    for i in (0..64).rev() {
        result = result * result % m;
        if (e >> i) & 1 == 1 {
            result = result * n % m;
        }
    }
    result
}

impl Curve {
    /// Chapter 7's tiny curve: y^2 = x^3 + 2x + 2 on the 17-hour clock.
    pub const SEVENTEEN: Curve = Curve { a: 2, b: 2, p: 17 };

    /// Does (x, y) fit the equation, on the clock?
    pub fn contains(&self, x: u64, y: u64) -> bool {
        let p = self.p;
        y * y % p == (x * x % p * x + self.a * x + self.b) % p
    }

    /// Every point of the curve: try each x and each y on the clock.
    pub fn points(&self) -> Vec<Point> {
        let mut found = vec![Zero];
        for x in 0..self.p {
            for y in 0..self.p {
                if self.contains(x, y) {
                    found.push(At(x, y));
                }
            }
        }
        found
    }

    /// The number that multiplies with `n` to give 1 on the clock. On a
    /// clock of prime size, n^(p-1) is 1, so n^(p-2) is one step short.
    pub fn inverse(&self, n: u64) -> u64 {
        pow(n, self.p - 2, self.p)
    }

    /// The mirror image of a point: the same x, y flipped to -y.
    pub fn neg(&self, pt: Point) -> Point {
        match pt {
            Zero => Zero,
            At(x, y) => At(x, (self.p - y) % self.p),
        }
    }

    /// Chord and tangent (SEC 1 2.2.1): draw the line through the two
    /// points, find where it meets the curve a third time, and flip.
    pub fn add(&self, one: Point, two: Point) -> Point {
        let (At(x1, y1), At(x2, y2)) = (one, two) else {
            return if one == Zero { two } else { one };
        };
        let p = self.p;
        if x1 == x2 && (y1 + y2) % p == 0 {
            return Zero; // a point plus its mirror image: a vertical line
        }
        // the slope of the line: "divide" is "multiply by the inverse"
        let slope = if x1 == x2 {
            // the same point twice: the tangent, (3x^2 + a) / 2y
            (3 * x1 * x1 + self.a) % p * self.inverse(2 * y1 % p) % p
        } else {
            (y2 + p - y1) % p * self.inverse((x2 + p - x1) % p) % p
        };
        let x3 = (slope * slope + 2 * p - x1 - x2) % p;
        // the line's third crossing has height y1 + slope * (x3 - x1)
        let crossing = (y1 + slope * ((x3 + p - x1) % p)) % p;
        At(x3, (p - crossing) % p) // flip it
    }

    /// `k` times the point: double-and-add, the curve's square-and-multiply.
    pub fn mul(&self, k: u64, pt: Point) -> Point {
        let mut result = Zero;
        for i in (0..64).rev() {
            result = self.add(result, result);
            if (k >> i) & 1 == 1 {
                result = self.add(result, pt);
            }
        }
        result
    }

    /// `k` times the point, by the ladder: two points, always one addition
    /// and one doubling per bit of `k`, whatever the bit is.
    pub fn ladder(&self, k: u64, pt: Point) -> Point {
        let (mut r0, mut r1) = (Zero, pt); // r1 is always r0 + pt
        for i in (0..64).rev() {
            if (k >> i) & 1 == 0 {
                r1 = self.add(r0, r1);
                r0 = self.add(r0, r0);
            } else {
                r0 = self.add(r0, r1);
                r1 = self.add(r1, r1);
            }
        }
        r0
    }

    /// pt, 2pt, 3pt, ... until the walk comes back to the zero point.
    pub fn walk(&self, pt: Point) -> Vec<Point> {
        let mut all = vec![pt];
        while all[all.len() - 1] != Zero {
            all.push(self.add(all[all.len() - 1], pt));
        }
        all
    }
}

impl std::fmt::Display for Point {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Zero => write!(f, "zero"),
            At(x, y) => write!(f, "({x},{y})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: Curve = Curve::SEVENTEEN;
    const G: Point = At(5, 1);

    #[test]
    fn eighteen_points_and_zero() {
        // (5, 1): 1 * 1 = 1, and 125 + 10 + 2 = 137 = 8 * 17 + 1
        assert!(C.contains(5, 1));
        assert!(!C.contains(5, 2));
        let pts = C.points();
        assert_eq!(pts.len(), 19);
        assert_eq!(pts[1..4], [At(0, 6), At(0, 11), At(3, 1)]);
    }

    #[test]
    fn an_inverse_by_hand() {
        // 2 * 9 = 18 = 17 + 1, so 9 is the inverse of 2 on the 17-clock
        assert_eq!(C.inverse(2), 9);
        for n in 1..17 {
            assert_eq!(n * C.inverse(n) % 17, 1);
        }
    }

    #[test]
    fn tiny_clock() {
        // doubling G: slope (3*25 + 2) / 2 = 77 * 9 = 13; x = 169 - 10 = 6
        assert_eq!(C.add(G, G), At(6, 3));
        // G + 2G: slope (3 - 1) / (6 - 5) = 2; x = 4 - 5 - 6 = 10
        assert_eq!(C.add(G, At(6, 3)), At(10, 6));
        // a point plus its mirror image is zero
        assert_eq!(C.add(G, C.neg(G)), Zero);
    }

    #[test]
    fn the_walk_comes_back_after_19() {
        let walk = C.walk(G);
        assert_eq!(walk.len(), 19);
        assert_eq!(walk[17], At(5, 16)); // 18G is G's mirror image
        assert_eq!(walk[18], Zero);
        // every point of the curve shows up exactly once
        let mut sorted = walk.clone();
        sorted.sort_by_key(|p| format!("{p:?}"));
        let mut all = C.points();
        all.sort_by_key(|p| format!("{p:?}"));
        assert_eq!(sorted, all);
    }

    #[test]
    fn ladder_and_double_and_add_agree() {
        for k in 0..40 {
            assert_eq!(C.ladder(k, G), C.mul(k, G));
        }
        assert_eq!(C.ladder(6, G), At(16, 13));
    }

    #[test]
    fn tiny_diffie_hellman() {
        // chapter 6's secret numbers, a = 6 and b = 15, on the curve
        let (a, b) = (6, 15);
        let (alice, bob) = (C.mul(a, G), C.mul(b, G));
        assert_eq!((alice, bob), (At(16, 13), At(3, 16)));
        // both reach 90G, which is 14G: the multiples wrap after 19
        assert_eq!(C.mul(a, bob), At(9, 1));
        assert_eq!(C.mul(b, alice), At(9, 1));
        assert_eq!(C.mul(90 % 19, G), At(9, 1));
    }
}
