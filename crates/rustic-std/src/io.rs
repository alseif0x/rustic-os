// SPDX-License-Identifier: Apache-2.0
//! Portable `#![no_std]` I/O traits and error types mirroring `std::io`.
#![forbid(unsafe_code)]

use alloc::{string::String, vec::Vec};
use core::fmt;

/// Categorized I/O failure kinds matching `std::io::ErrorKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    WouldBlock,
    InvalidInput,
    InvalidData,
    TimedOut,
    WriteZero,
    UnexpectedEof,
    Unsupported,
    StorageFull,
    Other,
}

/// Lightweight `#![no_std]` I/O error carrying an [`ErrorKind`] and message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: &'static str,
}

impl Error {
    /// Creates an [`Error`] from a kind and static diagnostic string.
    pub const fn new(kind: ErrorKind, message: &'static str) -> Self {
        Self { kind, message }
    }

    /// Returns the categorized [`ErrorKind`].
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the diagnostic message.
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl core::error::Error for Error {}

/// Result alias for `rustic_std::io`.
pub type Result<T> = core::result::Result<T, Error>;

/// Positioning anchor for [`Seek::seek`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekFrom {
    Start(u64),
    End(i64),
    Current(i64),
}

/// Byte-oriented input stream trait matching `std::io::Read`.
pub trait Read {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> Result<usize> {
        let mut total = 0usize;
        let mut scratch = [0u8; 4096];
        loop {
            let n = self.read(&mut scratch)?;
            if n == 0 {
                return Ok(total);
            }
            buf.extend_from_slice(&scratch[..n]);
            total += n;
        }
    }

    fn read_to_string(&mut self, buf: &mut String) -> Result<usize> {
        let mut bytes = Vec::new();
        let n = self.read_to_end(&mut bytes)?;
        let text = core::str::from_utf8(&bytes).map_err(|_| {
            Error::new(ErrorKind::InvalidData, "stream did not contain valid UTF-8")
        })?;
        buf.push_str(text);
        Ok(n)
    }

    fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = self.read(buf)?;
            if n == 0 {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

/// Byte-oriented output stream trait matching `std::io::Write`.
pub trait Write {
    fn write(&mut self, buf: &[u8]) -> Result<usize>;
    fn flush(&mut self) -> Result<()>;

    fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf)?;
            if n == 0 {
                return Err(Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            buf = &buf[n..];
        }
        Ok(())
    }
}

/// Random-access cursor positioning trait matching `std::io::Seek`.
pub trait Seek {
    fn seek(&mut self, pos: SeekFrom) -> Result<u64>;
}

/// In-memory cursor over a byte buffer implementing [`Read`], [`Write`], and [`Seek`].
#[derive(Clone, Debug, Default)]
pub struct Cursor<T> {
    inner: T,
    pos: u64,
}

impl<T> Cursor<T> {
    pub const fn new(inner: T) -> Self {
        Self { inner, pos: 0 }
    }
    pub const fn position(&self) -> u64 {
        self.pos
    }
    pub fn set_position(&mut self, pos: u64) {
        self.pos = pos;
    }
    pub const fn get_ref(&self) -> &T {
        &self.inner
    }
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsRef<[u8]>> Read for Cursor<T> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let slice = self.inner.as_ref();
        let pos = usize::try_from(self.pos).unwrap_or(slice.len());
        if pos >= slice.len() {
            return Ok(0);
        }
        let avail = &slice[pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for Cursor<Vec<u8>> {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let pos = usize::try_from(self.pos)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "cursor position overflow"))?;
        let end = pos
            .checked_add(buf.len())
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "cursor write overflow"))?;
        if end > self.inner.len() {
            self.inner.resize(end, 0);
        }
        self.inner[pos..end].copy_from_slice(buf);
        self.pos = end as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

impl<T: AsRef<[u8]>> Seek for Cursor<T> {
    fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
        let base = match pos {
            SeekFrom::Start(n) => {
                self.pos = n;
                return Ok(n);
            }
            SeekFrom::End(delta) => (self.inner.as_ref().len() as i64).checked_add(delta),
            SeekFrom::Current(delta) => (self.pos as i64).checked_add(delta),
        };
        let next = base.and_then(|v| u64::try_from(v).ok()).ok_or_else(|| {
            Error::new(ErrorKind::InvalidInput, "invalid seek to negative offset")
        })?;
        self.pos = next;
        Ok(next)
    }
}
