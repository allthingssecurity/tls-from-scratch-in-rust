//! DER (ITU-T X.690): the byte format of certificates. Every item is a
//! tag byte (what kind of thing), a length (how many bytes follow) and
//! the value: "TLV". A SEQUENCE's value is more items, so they nest.
//! This reader knows only what a certificate needs.

use std::fmt;

// The tag bytes a certificate uses (X.690 8.1.2: bit 6, 0x20, marks a
// container; the top two bits mark the class: 0x80 is "context").
pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const IA5_STRING: u8 = 0x16;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// What was wrong, and at which byte of the input.
#[derive(Debug, PartialEq, Eq)]
pub struct Error {
    pub at: usize,
    pub what: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "DER: byte {}: {}", self.at, self.what)
    }
}

fn err<T>(at: usize, what: &str) -> Result<T, Error> {
    Err(Error {
        at,
        what: what.to_string(),
    })
}

/// One item: its tag, its value, and where the value starts.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    /// The whole item, tag and length included (a signature covers these
    /// exact bytes).
    pub raw: &'a [u8],
    /// Offset of the value in the outermost input, for error messages.
    pub at: usize,
}

impl<'a> Tlv<'a> {
    /// A reader over the items inside this one.
    pub fn reader(&self) -> Reader<'a> {
        Reader {
            bytes: self.value,
            pos: 0,
            base: self.at,
        }
    }
}

/// Reads items one after another from a run of bytes.
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    base: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader {
            bytes,
            pos: 0,
            base: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    /// The next item's tag, without reading it.
    pub fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Offset of the next byte in the outermost input.
    pub fn offset(&self) -> usize {
        self.base + self.pos
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let b = self.bytes.get(self.pos).copied();
        let at = self.offset();
        self.pos += 1;
        b.map_or_else(|| err(at, "ends in the middle of an item"), Ok)
    }

    /// X.690 8.1.3: one byte below 0x80 is the length itself; 0x81 to
    /// 0x84 say how many length bytes follow. DER (10.1) wants the
    /// shortest form, so anything longer is refused.
    fn length(&mut self) -> Result<usize, Error> {
        let at = self.offset();
        let first = self.byte()?;
        if first < 0x80 {
            return Ok(first as usize);
        }
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return err(at, "length form DER does not allow");
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | self.byte()? as usize;
        }
        if len < 0x80 || len >> (8 * (count - 1)) == 0 {
            return err(at, "length not in its shortest form");
        }
        Ok(len)
    }

    /// Read the next item, whatever its tag.
    pub fn read(&mut self) -> Result<Tlv<'a>, Error> {
        let start = self.pos;
        let tag = self.byte()?;
        if tag & 0x1f == 0x1f {
            return err(self.offset() - 1, "multi-byte tag");
        }
        let len = self.length()?;
        let at = self.offset();
        if self.bytes.len() - self.pos < len {
            return err(at, &format!("length {len} runs past the end"));
        }
        let value = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        let raw = &self.bytes[start..self.pos];
        Ok(Tlv {
            tag,
            value,
            raw,
            at,
        })
    }

    /// Read the next item and insist on its tag.
    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, Error> {
        let at = self.offset();
        let item = self.read()?;
        if item.tag != tag {
            let what =
                format!("expected tag {tag:02x}, found {:02x}", item.tag);
            return err(at, &what);
        }
        Ok(item)
    }

    /// Read the next item only if it has this tag (an OPTIONAL field).
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, Error> {
        if self.peek() == Some(tag) {
            self.read().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Nothing may follow the last field.
    pub fn finish(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            err(self.offset(), "unexpected bytes after the last field")
        }
    }
}

/// X.690 8.19: the first byte holds the first two numbers as 40 * a + b;
/// every later number is written 7 bits per byte, high bit 1 on all but
/// its last byte. `2a 86 48 ce 3d 02 01` is 1.2.840.10045.2.1.
pub fn oid_to_string(item: &Tlv) -> Result<String, Error> {
    let bytes = item.value;
    let mut numbers: Vec<u64> = Vec::new();
    let mut n: u64 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if n == 0 && b == 0x80 {
            return err(item.at + i, "OID number with a needless 80");
        }
        if n >> 57 != 0 {
            return err(item.at + i, "OID number too large");
        }
        n = (n << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            numbers.push(n);
            n = 0;
        }
    }
    if numbers.is_empty() || bytes.last().is_some_and(|b| b & 0x80 != 0) {
        return err(item.at, "OID cut short");
    }
    let first = numbers[0];
    let (a, b) = if first < 80 {
        (first / 40, first % 40)
    } else {
        (2, first - 80)
    };
    let mut text = format!("{a}.{b}");
    for n in &numbers[1..] {
        text.push_str(&format!(".{n}"));
    }
    Ok(text)
}

/// A non-negative INTEGER's bytes, big-endian, without the 00 that X.690
/// (8.3) puts in front when the top bit is set.
pub fn unsigned<'a>(item: &Tlv<'a>) -> Result<&'a [u8], Error> {
    match item.value {
        [] => err(item.at, "empty INTEGER"),
        [b, ..] if *b >= 0x80 => err(item.at, "negative INTEGER"),
        [0, rest @ ..] if !rest.is_empty() => Ok(rest),
        v => Ok(v),
    }
}

/// A BIT STRING's bytes: the first value byte counts unused bits at the
/// end (X.690 8.6.2); keys and signatures always have none.
pub fn bits<'a>(item: &Tlv<'a>) -> Result<(u8, &'a [u8]), Error> {
    match item.value {
        [unused, rest @ ..] if *unused < 8 => Ok((*unused, rest)),
        _ => err(item.at, "BIT STRING without its unused-bits byte"),
    }
}

// ---- Writing: the mirror image. Each function returns one whole item.

/// Tag, shortest length, value.
pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(value);
    out
}

/// A container: its items written one after another.
pub fn seq(tag: u8, items: &[Vec<u8>]) -> Vec<u8> {
    tlv(tag, &items.concat())
}

/// A non-negative INTEGER from big-endian bytes, in as few bytes as it
/// needs, with a 00 in front if the top bit is set.
pub fn integer(bytes: &[u8]) -> Vec<u8> {
    let skip = bytes.iter().take_while(|&&b| b == 0).count();
    let mut value = bytes[skip.min(bytes.len().saturating_sub(1))..].to_vec();
    if value.is_empty() || value[0] >= 0x80 {
        value.insert(0, 0);
    }
    tlv(INTEGER, &value)
}

/// "1.2.840.10045.2.1" to `06 07 2a 86 48 ce 3d 02 01`.
pub fn oid(dotted: &str) -> Vec<u8> {
    let n: Vec<u64> = dotted.split('.').map(|s| s.parse().unwrap()).collect();
    let mut value = Vec::new();
    let mut numbers = vec![40 * n[0] + n[1]];
    numbers.extend_from_slice(&n[2..]);
    for mut x in numbers {
        let mut seven = vec![(x & 0x7f) as u8];
        x >>= 7;
        while x > 0 {
            seven.push(0x80 | (x & 0x7f) as u8);
            x >>= 7;
        }
        value.extend(seven.iter().rev());
    }
    tlv(OID, &value)
}

/// A BIT STRING with no unused bits.
pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    tlv(BIT_STRING, &[&[0], bytes].concat())
}

pub fn boolean(b: bool) -> Vec<u8> {
    tlv(BOOLEAN, &[if b { 0xff } else { 0x00 }])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_by_hand() {
        // 02 01 05: INTEGER, 1 byte, 5
        let item = Reader::new(&[0x02, 0x01, 0x05]).read().unwrap();
        assert_eq!((item.tag, item.value), (INTEGER, &[5u8][..]));
        // 30 06 02 01 05 01 01 ff: SEQUENCE { INTEGER 5, BOOLEAN TRUE }
        let bytes = [0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xff];
        let outer = Reader::new(&bytes).expect(SEQUENCE).unwrap();
        let mut inner = outer.reader();
        assert_eq!(inner.expect(INTEGER).unwrap().value, [5]);
        assert_eq!(inner.expect(BOOLEAN).unwrap().value, [0xff]);
        assert!(inner.is_empty());
        assert_eq!(seq(SEQUENCE, &[integer(&[5]), boolean(true)]), bytes);
    }

    #[test]
    fn oids_by_hand() {
        // 55 04 03: 0x55 = 85 = 40 * 2 + 5, so 2.5; then 4, then 3
        let cn = [0x06, 0x03, 0x55, 0x04, 0x03];
        let item = Reader::new(&cn).read().unwrap();
        assert_eq!(oid_to_string(&item).unwrap(), "2.5.4.3");
        assert_eq!(oid("2.5.4.3"), cn);
        // 840 = 6 * 128 + 72: 86 48; 10045 = 78 * 128 + 61: ce 3d
        let ec = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        let item = Reader::new(&ec).read().unwrap();
        assert_eq!(oid_to_string(&item).unwrap(), "1.2.840.10045.2.1");
        assert_eq!(oid("1.2.840.10045.2.1"), ec);
        // X.690 8.19.5's own example: {2 999 3} is 06 03 88 37 03
        assert_eq!(oid("2.999.3"), [0x06, 0x03, 0x88, 0x37, 0x03]);
        let item = Reader::new(&[0x06, 0x03, 0x88, 0x37, 0x03]).read();
        assert_eq!(oid_to_string(&item.unwrap()).unwrap(), "2.999.3");
    }

    #[test]
    fn lengths() {
        // X.690 8.1.3.5's example: 201 is 81 c9
        let long = tlv(OCTET_STRING, &[0; 201]);
        assert_eq!(long[..3], [0x04, 0x81, 0xc9]);
        assert_eq!(Reader::new(&long).read().unwrap().value.len(), 201);
        assert_eq!(tlv(OCTET_STRING, &[0; 383])[..4], [0x04, 0x82, 0x01, 0x7f]);
        // the long form for a short length is not DER; nor is 80
        assert!(
            Reader::new(&[0x04, 0x81, 0x05, 0, 0, 0, 0, 0])
                .read()
                .is_err()
        );
        assert!(Reader::new(&[0x30, 0x80, 0x00, 0x00]).read().is_err());
        // a length past the end, and an empty input, are errors not panics
        let e = Reader::new(&[0x30, 0x05, 0x02]).read().unwrap_err();
        assert_eq!(e.at, 2);
        assert!(Reader::new(&[]).read().is_err());
    }

    #[test]
    fn integers() {
        // X.690 8.3: 127 is 02 01 7f, 128 is 02 02 00 80, 65537 02 03 01 00 01
        assert_eq!(integer(&[0x7f]), [0x02, 0x01, 0x7f]);
        assert_eq!(integer(&[0x80]), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(integer(&[0, 1, 0, 1]), [0x02, 0x03, 0x01, 0x00, 0x01]);
        assert_eq!(integer(&[0]), [0x02, 0x01, 0x00]);
        let item = Reader::new(&[0x02, 0x02, 0x00, 0x80]).read().unwrap();
        assert_eq!(unsigned(&item).unwrap(), [0x80]);
    }
}
