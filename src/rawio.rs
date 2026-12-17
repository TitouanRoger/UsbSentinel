use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

const ALIGN: usize = 4096;
#[cfg(windows)]
const NO_BUFFERING: u32 = 0x2000_0000;
#[cfg(windows)]
const WRITE_THROUGH: u32 = 0x8000_0000;

pub struct RawFile {
    file: File,
    buf: Vec<u8>,
    off: usize,
    chunk: usize,
    writing: bool,
}

impl RawFile {
    fn new(file: File, chunk: usize, writing: bool) -> Self {
        let buf = vec![0u8; chunk + ALIGN];
        let off = (ALIGN - (buf.as_ptr() as usize % ALIGN)) % ALIGN;
        RawFile {
            file,
            buf,
            off,
            chunk,
            writing,
        }
    }

    pub fn create(path: &Path, chunk: usize) -> std::io::Result<Self> {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            o.share_mode(0).custom_flags(NO_BUFFERING | WRITE_THROUGH);
        }
        Ok(Self::new(o.open(path)?, chunk, true))
    }

    pub fn open(path: &Path, chunk: usize) -> std::io::Result<Self> {
        let mut o = OpenOptions::new();
        o.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            o.share_mode(0).custom_flags(NO_BUFFERING);
        }
        Ok(Self::new(o.open(path)?, chunk, false))
    }

    pub fn write_block(&mut self, data: &[u8]) -> std::io::Result<()> {
        if data.len() != self.chunk {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bloc de taille incorrecte",
            ));
        }
        let (off, chunk) = (self.off, self.chunk);
        self.buf[off..off + chunk].copy_from_slice(data);
        self.file.write_all(&self.buf[off..off + chunk])
    }

    pub fn read_block(&mut self) -> std::io::Result<&[u8]> {
        let (off, chunk) = (self.off, self.chunk);
        let mut filled = 0;
        while filled < chunk {
            let n = self.file.read(&mut self.buf[off + filled..off + chunk])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok(&self.buf[off..off + filled])
    }

    pub fn close(self) {
        if self.writing {
            let _ = self.file.sync_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("t.bin");
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        let mut w = RawFile::create(&p, data.len()).unwrap();
        w.write_block(&data).unwrap();
        assert!(w.write_block(&data[..10]).is_err());
        w.close();
        let mut r = RawFile::open(&p, data.len()).unwrap();
        assert_eq!(r.read_block().unwrap(), &data[..]);
        assert!(r.read_block().unwrap().is_empty());
        assert!(RawFile::create(&p, 4096).is_err());
    }
}
