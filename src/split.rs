//! Access to updates that are split across multiple files on disk.
//!
//! The parts are treated as a single logical file without loading them into memory.

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

#[cfg(unix)]
fn read_file_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

/// Unlike on Unix, this moves the file's cursor. Callers must not rely on its position.
#[cfg(windows)]
fn read_file_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt as _;

    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

struct Part {
    file: File,
    start: u64,
    len: u64,
}

/// The concatenation of a split update's parts (`.000`, `.001`, ...).
pub(crate) struct SplitFile {
    parts: Vec<Part>,
    len: u64,
}

impl SplitFile {
    /// Opens all parts belonging to the split update whose first part is at `path`.
    pub(crate) fn open(path: &Path) -> Result<Self, crate::squashed::Error> {
        let pattern = format!(
            "{}.*",
            glob::Pattern::escape(path.with_extension("").to_str().unwrap())
        );

        let mut paths: Vec<_> = glob::glob(&pattern)?.filter_map(Result::ok).collect();
        paths.sort();

        let mut parts = Vec::with_capacity(paths.len());
        let mut len = 0;
        for path in paths {
            let file = File::open(path)?;
            let part_len = file.metadata()?.len();
            parts.push(Part {
                file,
                start: len,
                len: part_len,
            });
            len += part_len;
        }
        Ok(Self { parts, len })
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// Fills `buf` with the bytes starting at `offset`, reading across parts as needed.
    pub(crate) fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !buf.is_empty() {
            let index = self.parts.partition_point(|p| p.start + p.len <= offset);
            let part = self
                .parts
                .get(index)
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            let offset_in_part = offset - part.start;
            let available = part.len - offset_in_part;
            let n = usize::try_from(available).map_or(buf.len(), |a| a.min(buf.len()));
            read_file_exact_at(&part.file, &mut buf[..n], offset_in_part)?;
            buf = &mut buf[n..];
            offset += n as u64;
        }
        Ok(())
    }

    /// Returns true if the logical file begins with `prefix`.
    pub(crate) fn starts_with(&self, prefix: &[u8]) -> io::Result<bool> {
        if self.len < prefix.len() as u64 {
            return Ok(false);
        }
        let mut buf = vec![0; prefix.len()];
        self.read_exact_at(&mut buf, 0)?;
        Ok(buf == prefix)
    }
}

/// A `Read + Seek` cursor over a [`SplitFile`].
pub(crate) struct SplitReader {
    file: SplitFile,
    position: u64,
}

impl SplitReader {
    pub(crate) fn new(file: SplitFile) -> Self {
        Self { file, position: 0 }
    }
}

impl Read for SplitReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.file.len().saturating_sub(self.position);
        let n = usize::try_from(remaining).map_or(buf.len(), |r| r.min(buf.len()));
        self.file.read_exact_at(&mut buf[..n], self.position)?;
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for SplitReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_position = match pos {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => self.file.len().checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        };
        self.position = new_position.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative or overflowing position",
            )
        })?;
        Ok(self.position)
    }
}
