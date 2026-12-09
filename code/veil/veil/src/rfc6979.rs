//! Deterministic nonces for ECDSA (RFC 6979, section 3.2): k is made by
//! chapter 4's HMAC from the private key and the message's hash, so the
//! same message always gets the same k and two messages never share one,
//! with no random source to fail.

use crate::bignum::Big;
use crate::curve::Curve;
use crate::ecdsa::hash_to_number;
use crate::hashalg::HashAlg;

/// The generator's state, K and V in the RFC's letters.
pub struct Nonces<'a> {
    curve: &'a Curve,
    hash: HashAlg,
    key: Vec<u8>,
    v: Vec<u8>,
    started: bool,
}

impl<'a> Nonces<'a> {
    /// RFC 6979 3.2 steps a to g: mix the private key and the hash into
    /// K and V with HMAC, twice.
    pub fn new(
        curve: &'a Curve,
        hash: HashAlg,
        d: &Big,
        digest: &[u8],
    ) -> Nonces<'a> {
        let len = curve.n.bits().div_ceil(8);
        let x = d.to_be_bytes(len).expect("d is below n"); // int2octets
        // bits2octets: the hash as a number below n, as `len` bytes
        let h = hash_to_number(curve, digest);
        let h = h.sub(&curve.n).unwrap_or(h);
        let h = h.to_be_bytes(len).expect("h is below n");
        let mut g = Nonces {
            curve,
            hash,
            key: vec![0x00; hash.size()], // step c
            v: vec![0x01; hash.size()],   // step b
            started: false,
        };
        for byte in [0x00, 0x01] {
            // steps d and e, then f and g
            g.key = g.mac(&[&g.v[..], &[byte], &x, &h].concat());
            g.v = g.mac(&g.v);
        }
        g
    }

    fn mac(&self, data: &[u8]) -> Vec<u8> {
        self.hash.hmac(&self.key, data)
    }

    /// RFC 6979 3.2 step h: the next k from 1 to n - 1. Each call after
    /// the first stirs K and V once more, for when a k had to be skipped.
    pub fn next_k(&mut self) -> Big {
        let n = &self.curve.n;
        loop {
            if self.started {
                self.key = self.mac(&[&self.v[..], &[0x00]].concat());
                self.v = self.mac(&self.v);
            }
            self.started = true;
            let mut t = Vec::new();
            while 8 * t.len() < n.bits() {
                self.v = self.mac(&self.v);
                t.extend_from_slice(&self.v);
            }
            let k = hash_to_number(self.curve, &t); // bits2int
            if !k.is_zero() && k < *n {
                return k;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::bignum::Big;
    use crate::curve::{Curve, Point};
    use crate::ecdsa::{self, Signature};
    use crate::hashalg::HashAlg;

    fn hex(s: &str) -> Big {
        Big::from_hex(s).unwrap()
    }

    /// One case of RFC 6979's appendix: key, public point, message, k, r, s.
    fn case(
        c: &Curve,
        h: HashAlg,
        x: &str,
        u: [&str; 2],
        m: &str,
        krs: [&str; 3],
    ) {
        let d = hex(x);
        let q = c.mul(&d, &c.g);
        assert_eq!(q, Point::At(hex(u[0]), hex(u[1])));
        let digest = h.hash(m.as_bytes());
        let mut nonces = super::Nonces::new(c, h, &d, &digest);
        assert_eq!(nonces.next_k(), hex(krs[0]));
        let sig = ecdsa::sign(c, h, &d, m.as_bytes());
        assert_eq!(
            sig,
            Signature {
                r: hex(krs[1]),
                s: hex(krs[2])
            }
        );
        assert_eq!(ecdsa::verify_message(c, h, &q, m.as_bytes(), &sig), Ok(()));
        let other = format!("{m}!");
        let refused = ecdsa::verify_message(c, h, &q, other.as_bytes(), &sig);
        assert_eq!(refused, Err(ecdsa::Error::Mismatch));
    }

    #[test]
    fn rfc6979_a25_p256_sha256() {
        let x = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B12\
             7B8A622B120F6721";
        let u = [
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6C\
             E669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F51\
             77A3C294D4462299",
        ];
        case(
            &Curve::p256(),
            HashAlg::Sha256,
            x,
            u,
            "sample",
            [
                "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F2\
                 4D6129493D8AAD60",
                "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991\
                 C34D0EA84EAF3716",
                "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF406\
                 4DC4AB2F843ACDA8",
            ],
        );
        case(
            &Curve::p256(),
            HashAlg::Sha256,
            x,
            u,
            "test",
            [
                "D16B6AE827F17175E040871A1C7EC3500192C4C92677336E\
                 C2537ACAEE0008E0",
                "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B35\
                 4F28D3B0B7D38367",
                "019F4113742A2B14BD25926B49C649155F267E60D3814B4C\
                 0CC84250E46F0083",
            ],
        );
    }

    #[test]
    fn rfc6979_a26_p384_sha384() {
        let x = "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA\
                 9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5";
        let u = [
            "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E\
             06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
            "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9\
             F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
        ];
        case(
            &Curve::p384(),
            HashAlg::Sha384,
            x,
            u,
            "sample",
            [
                "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA8\
                 7A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9",
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA7\
                 3D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526\
                 203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
            ],
        );
    }
}
