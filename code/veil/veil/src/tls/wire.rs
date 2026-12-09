//! TLS's byte format (RFC 9846 section 3): big-endian numbers of 1, 2 or
//! 3 bytes, and lists that start with their own length.

use std::fmt;

/// A message that does not parse: what was expected, and where.
#[derive(Debug, PartialEq, Eq)]
pub struct DecodeError {
    pub what: &'static str,
    pub at: usize,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "cannot decode {} at byte {}", self.what, self.at)
    }
}

/// Reads a message front to back. Every read checks the length first,
/// so a short or lying message gives an error, never a panic.
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    base: usize, // where `bytes` starts in the whole message
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader {
            bytes,
            pos: 0,
            base: 0,
        }
    }

    pub fn take(
        &mut self,
        n: usize,
        what: &'static str,
    ) -> Result<&'a [u8], DecodeError> {
        let at = self.base + self.pos;
        let end = self.pos.checked_add(n).filter(|&e| e <= self.bytes.len());
        let end = end.ok_or(DecodeError { what, at })?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    /// A number of `n` bytes, high byte first.
    pub fn number(
        &mut self,
        n: usize,
        what: &'static str,
    ) -> Result<usize, DecodeError> {
        let b = self.take(n, what)?;
        Ok(b.iter().fold(0, |acc, &x| acc << 8 | x as usize))
    }

    pub fn u8(&mut self, what: &'static str) -> Result<u8, DecodeError> {
        Ok(self.take(1, what)?[0])
    }

    pub fn u16(&mut self, what: &'static str) -> Result<u16, DecodeError> {
        Ok(self.number(2, what)? as u16)
    }

    /// A list `<0..2^(8*n)-1>`: an `n`-byte length, then that many bytes,
    /// returned as a reader of its own.
    pub fn list(
        &mut self,
        n: usize,
        what: &'static str,
    ) -> Result<Reader<'a>, DecodeError> {
        let len = self.number(n, what)?;
        let base = self.base + self.pos;
        let bytes = self.take(len, what)?;
        Ok(Reader {
            bytes,
            pos: 0,
            base,
        })
    }

    /// Everything not read yet.
    pub fn rest(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }

    pub fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    /// Refuse bytes left over after the last field.
    pub fn end(&self, what: &'static str) -> Result<(), DecodeError> {
        match self.is_empty() {
            true => Ok(()),
            false => Err(DecodeError {
                what,
                at: self.base + self.pos,
            }),
        }
    }
}

/// Append `body` with its length in front, as `n` bytes.
pub fn put_list(out: &mut Vec<u8>, n: usize, body: &[u8]) {
    let len = body.len().to_be_bytes();
    out.extend_from_slice(&len[len.len() - n..]);
    out.extend_from_slice(body);
}
