use std::{
    ffi::{CStr, FromBytesUntilNulError, OsStr},
    io::Cursor,
    path::Path,
    result::Result,
    sync::{Arc, Mutex},
};

use binrw::{BinRead, PosValue};
use thiserror::Error;

use crate::{chunks, squashed};

pub(crate) const HMAC_KEY: &[u8] = &[
    0x8e, 0x1f, 0x55, 0x43, 0xc2, 0xf5, 0x4a, 0x11, 0x67, 0x3a, 0x28, 0x2a, 0x2f, 0x87, 0xc0, 0x06,
];

#[derive(Error, Debug)]
pub enum OpenError {
    #[error("Failed to read file: {0}")]
    IOError(#[from] std::io::Error),
    #[error("Failed to parse file: {0}")]
    Parse(#[from] binrw::Error),
    #[error("File name contained invalid UTF-8: {0}")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("Failed to read C-style string: {0}")]
    From(#[from] FromBytesUntilNulError),
    #[error("Failed to read SquashFS file: {0}")]
    SquashFS(#[from] squashed::Error),
    #[error("Invalid file name: {0}")]
    GlobError(#[from] glob::PatternError),
    #[error("Unknown file type")]
    UnknownFileType,
    #[error("Directory does not appear to contain a split SPK file")]
    DirectoryDoesNotContainSplitSPK,
    #[error("Failed to open update in zip archive: {0}")]
    Archive(#[from] crate::archive::Error),
}

#[derive(Error, Debug)]
pub enum ReadError {
    #[error("Failed to read file: {0}")]
    IOError(#[from] std::io::Error),
    #[error("Failed to parse file: {0}")]
    Parse(#[from] binrw::Error),
}

trait SeekableReader: std::io::Read + std::io::Seek + Send {}
impl<T> SeekableReader for T where T: std::io::Read + std::io::Seek + Send {}

pub struct SPKFile<'a> {
    pub packages: Vec<Package>,
    reader: Arc<Mutex<dyn SeekableReader + 'a>>,
    /// Holds files decompressed from a zip archive for as long as they may be read.
    temp_dir: Option<tempfile::TempDir>,
}

/// The kinds of input that [`SPKFile::open`] accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A single `.spk` file.
    Single,
    /// The first part (`.spk.NNN.000`) of an update split across several files.
    SplitFirstPart,
    /// A directory containing the parts of a split update.
    SplitDirectory,
    /// A `.zip` archive containing any of the above.
    ///
    /// Opening it decompresses the update to a temporary directory first.
    Zip,
}

impl InputKind {
    /// Determines how the update at `path` will be opened.
    pub fn of(path: &Path) -> Result<Self, OpenError> {
        if std::fs::metadata(path)?.is_dir() {
            return Ok(Self::SplitDirectory);
        }
        match path.extension().and_then(OsStr::to_str) {
            Some("spk") => Ok(Self::Single),
            Some("000") => Ok(Self::SplitFirstPart),
            Some("zip") => Ok(Self::Zip),
            None | Some(_) => Err(OpenError::UnknownFileType),
        }
    }
}

impl std::fmt::Debug for SPKFile<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("File")
            .field("packages", &self.packages)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub version: (u8, u8, u8),
    pub type_: chunks::PackageType,
    pub files: Vec<FileInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    pub(crate) offset: u64,
    pub(crate) data_size: u64,
    pub hmac: [u8; 20],
    pub md5: [u8; 16],
    pub mode: u16,
}

impl<'a> SPKFile<'a> {
    pub fn parse<R>(mut reader: R) -> Result<Self, OpenError>
    where
        R: std::io::Read + std::io::Seek + Send + 'a,
    {
        let spks = chunks::SPKS::read_le(&mut reader)?;

        let mut packages = Vec::new();
        for _ in 0..spks.chunk_count {
            let spk0 = PosValue::<chunks::SPK0>::read_le(&mut reader)?;
            let sidx = chunks::SIDX::read_le(&mut reader)?;

            // TODO: It's unclear what this is used for.
            let _ = chunks::SZ64::read_le(&mut reader);

            let strs = PosValue::<chunks::STRS>::read_le(&mut reader)?;
            let mut files = Vec::new();
            loop {
                let file_info =
                    PosValue::<chunks::FileInfo>::read_le_args(&mut reader, (strs.pos + 8,))?;
                if let chunks::FileInfo::FEND(_) = file_info.val {
                    break;
                }

                let file_info: chunks::FI64 = file_info.val.try_into().unwrap();
                files.push(FileInfo {
                    name: file_info.filename.to_string(),
                    size: file_info.file_size,
                    offset: file_info.data_offset,
                    data_size: file_info.data_size,
                    mode: file_info.mode,
                    hmac: file_info.data_hmac,
                    md5: file_info.data_md5,
                });
            }

            let sdat = PosValue::<chunks::SDAT>::read_le(&mut reader)?;
            for file in &mut files {
                file.offset += sdat.pos + sdat.header_size();
            }

            let package = Package {
                name: CStr::from_bytes_until_nul(&sidx.package_name)?
                    .to_str()?
                    .to_string(),
                version: (sidx.major_version, sidx.minor_version, sidx.patch_version),
                type_: sidx.package_type,
                files,
            };
            packages.push(package);

            // The next SPK0 starts at `offset`.
            let offset = spk0.pos + spk0.offset_to_next();
            reader.seek(std::io::SeekFrom::Start(offset))?;
        }

        Ok(Self {
            packages,
            reader: Arc::new(Mutex::new(reader)),
            temp_dir: None,
        })
    }

    pub fn open(path: &Path) -> Result<Self, OpenError> {
        Self::open_with_key(path, None)
    }

    /// Opens an SPK file, using `key` to decrypt it if it is wrapped in a LUKS2 container.
    pub fn open_with_key(path: &Path, key: Option<&[u8]>) -> Result<Self, OpenError> {
        match InputKind::of(path)? {
            InputKind::Single => Self::open_single_file(path),
            InputKind::SplitFirstPart => Self::open_split_squashed(path, key),
            InputKind::SplitDirectory => {
                let paths = glob::glob(&format!("{}/*.000", path.display()))?;
                let paths: Vec<_> = paths.filter_map(Result::ok).collect();
                if paths.len() != 1 {
                    Err(OpenError::DirectoryDoesNotContainSplitSPK)?;
                }
                Self::open_split_squashed(&paths[0], key)
            }
            InputKind::Zip => Self::open_zip(path, key),
        }
    }

    /// Opens the update contained in a zip archive.
    ///
    /// The update's files are decompressed to a temporary directory, which needs as much
    /// free space as the uncompressed update. The directory is removed when the returned
    /// `SPKFile` is dropped.
    pub fn open_zip(path: &Path, key: Option<&[u8]>) -> Result<Self, OpenError> {
        let directory = tempfile::Builder::new().prefix("spike-spk-").tempdir()?;
        let update_path = crate::archive::extract_update(path, directory.path())?;

        let mut file = Self::open_with_key(&update_path, key)?;
        file.temp_dir = Some(directory);
        Ok(file)
    }

    pub fn open_single_file(path: &Path) -> Result<Self, OpenError> {
        let file = std::fs::File::open(path)?;
        let reader = Box::new(file);
        Self::parse(reader)
    }

    pub fn open_split_squashed(path: &Path, key: Option<&[u8]>) -> Result<Self, OpenError> {
        let spk_file_data = squashed::extract_spk_file(path, key)?;
        Self::parse(Cursor::new(spk_file_data))
    }

    #[allow(clippy::cast_possible_truncation)]
    pub fn read(&self, file: &FileInfo) -> Result<Vec<u8>, ReadError> {
        let mut buf = Vec::with_capacity(file.data_size as usize);
        std::io::Read::read_to_end(&mut self.file_reader(file), &mut buf)?;
        Ok(buf)
    }

    /// Returns a reader over the contents of `file`, for processing it incrementally.
    ///
    /// Each call to `read` holds the lock on the underlying reader only for that call,
    /// so several files can be read concurrently.
    #[must_use]
    pub fn file_reader<'f>(&'f self, file: &FileInfo) -> FileReader<'f, 'a> {
        FileReader {
            spk: self,
            offset: file.offset,
            remaining: file.data_size,
        }
    }
}

/// A reader over the contents of a single file within an [`SPKFile`].
pub struct FileReader<'f, 'a> {
    spk: &'f SPKFile<'a>,
    offset: u64,
    remaining: u64,
}

impl std::io::Read for FileReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = usize::try_from(self.remaining).map_or(buf.len(), |r| r.min(buf.len()));
        if len == 0 {
            return Ok(0);
        }

        let mut reader = self.spk.reader.lock().unwrap();
        reader.seek(std::io::SeekFrom::Start(self.offset))?;
        let n = reader.read(&mut buf[..len])?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }

        self.offset += n as u64;
        self.remaining -= n as u64;
        Ok(n)
    }
}
