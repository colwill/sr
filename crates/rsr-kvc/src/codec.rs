//! The binary encoding shared by the disk log, snapshots and the wire protocol: fixed-width
//! big-endian integers, and byte strings prefixed with their length.

use anyhow::{bail, Result};

pub type Hash = [u8; 32];

#[derive(Default)]
pub struct Enc(pub Vec<u8>);

impl Enc {
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u64(v.len() as u64);
        self.0.extend_from_slice(v);
        self
    }

    pub fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }

    pub fn hash(&mut self, h: &Hash) -> &mut Self {
        self.0.extend_from_slice(h);
        self
    }

    pub fn opt_str(&mut self, v: Option<&str>) -> &mut Self {
        match v {
            Some(s) => self.u8(1).str(s),
            None => self.u8(0),
        }
    }

    pub fn opt_bytes(&mut self, v: Option<&[u8]>) -> &mut Self {
        match v {
            Some(b) => self.u8(1).bytes(b),
            None => self.u8(0),
        }
    }
}

pub struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    pub fn new(buf: &'a [u8]) -> Dec<'a> {
        Dec { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() - self.pos < n {
            bail!("truncated data: wanted {n} more byte(s)");
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into()?))
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u64()?;
        let n = usize::try_from(n).map_err(|_| anyhow::anyhow!("length {n} is too large"))?;
        self.take(n)
    }

    pub fn string(&mut self) -> Result<String> {
        Ok(String::from_utf8(self.bytes()?.to_vec())?)
    }

    pub fn hash(&mut self) -> Result<Hash> {
        Ok(self.take(32)?.try_into()?)
    }

    pub fn opt_string(&mut self) -> Result<Option<String>> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(self.string()?),
            t => bail!("bad option tag {t}"),
        })
    }

    pub fn opt_bytes(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(self.bytes()?.to_vec()),
            t => bail!("bad option tag {t}"),
        })
    }

    pub fn end(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            bail!("{} unexpected trailing byte(s)", self.buf.len() - self.pos);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut e = Enc::default();
        e.u8(7)
            .u32(9)
            .u64(u64::MAX)
            .str("héllo")
            .bytes(&[0, 1, 2])
            .hash(&[5; 32])
            .opt_str(None)
            .opt_bytes(Some(b"x"));
        let mut d = Dec::new(&e.0);
        assert_eq!(d.u8().unwrap(), 7);
        assert_eq!(d.u32().unwrap(), 9);
        assert_eq!(d.u64().unwrap(), u64::MAX);
        assert_eq!(d.string().unwrap(), "héllo");
        assert_eq!(d.bytes().unwrap(), &[0, 1, 2]);
        assert_eq!(d.hash().unwrap(), [5; 32]);
        assert_eq!(d.opt_string().unwrap(), None);
        assert_eq!(d.opt_bytes().unwrap(), Some(b"x".to_vec()));
        d.end().unwrap();
    }

    #[test]
    fn truncated_input_is_an_error() {
        let mut e = Enc::default();
        e.str("abcdef");
        assert!(Dec::new(&e.0[..e.0.len() - 1]).string().is_err());
        let mut e = Enc::default();
        e.u64(u64::MAX);
        assert!(Dec::new(&e.0).bytes().is_err());
    }
}
