use std::{
    ffi::OsStr,
    io::{Cursor, Read as _},
    path::Path,
    result::Result,
};

use backhand::{FilesystemReader, InnerNode};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Failed to read file: {0}")]
    IO(#[from] std::io::Error),
    #[error("Failed to load SquashFS file: {0}")]
    SquashFS(#[from] backhand::BackhandError),
    #[error("Invalid file name: {0}")]
    Glob(#[from] glob::PatternError),
    #[error("Failed to read ext4 file system: {0}")]
    Ext4(#[from] ext4_view::Ext4Error),
    #[error("No files found within SquashFS file system")]
    NoFilesFound,
    #[error("SquashFS file system did not contain a single .spk file as expected")]
    SPKFileNotFound,
    #[error("ext4 file system did not contain a .spk file as expected")]
    Ext4SPKFileNotFound,
    #[error("Failed to decrypt LUKS container: {0}")]
    Luks(#[from] crate::luks::Error),
    #[error("Update is a LUKS2 encrypted container; a key file must be provided to open it")]
    KeyRequired,
}

pub(crate) fn extract_spk_file(path: &Path, key: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let pattern = format!("{}.*", path.with_extension("").to_str().unwrap());

    let mut paths: Vec<_> = glob::glob(&pattern)?.filter_map(Result::ok).collect();
    paths.sort();

    let mut buffer: Vec<u8> = Vec::new();
    for path in paths {
        buffer.extend(std::fs::read(path)?);
    }

    // Spike 3 updates wrap an ext4 file system in a LUKS2 container, while
    // earlier split updates use a plain SquashFS file system.
    if crate::luks::is_luks(&buffer) {
        let key = key.ok_or(Error::KeyRequired)?;
        let decrypted = crate::luks::decrypt(&buffer, key)?;
        return extract_spk_from_ext4(decrypted);
    }

    extract_spk_from_squashfs(&buffer)
}

fn extract_spk_from_ext4(image: Vec<u8>) -> Result<Vec<u8>, Error> {
    let filesystem = ext4_view::Ext4::load(Box::new(image))?;
    for entry in filesystem.read_dir("/")? {
        let entry = entry?;
        if !entry.file_type()?.is_regular_file() {
            continue;
        }
        let path = entry.path();
        let is_spk = path
            .to_str()
            .ok()
            .and_then(|p| Path::new(p).extension())
            .is_some_and(|ext| ext == "spk");
        if is_spk {
            return Ok(filesystem.read(&path)?);
        }
    }
    Err(Error::Ext4SPKFileNotFound)
}

fn extract_spk_from_squashfs(buffer: &[u8]) -> Result<Vec<u8>, Error> {
    let mut reader = Cursor::new(buffer);

    let filesystem = FilesystemReader::from_reader(&mut reader)?;
    let Some(
        spk_file_node @ backhand::Node {
            inner: InnerNode::File(spk_file, ..),
            ..
        },
    ) = filesystem
        .files()
        .find(|n| matches!(n.inner, backhand::InnerNode::File(_)))
    else {
        return Err(Error::NoFilesFound)?;
    };

    let Some("spk") = Path::new(&spk_file_node.fullpath)
        .extension()
        .and_then(OsStr::to_str)
    else {
        return Err(Error::SPKFileNotFound)?;
    };

    let mut spk_file_reader = filesystem.file(spk_file).reader();
    let mut spk_file_contents = vec![];
    spk_file_contents.reserve_exact(spk_file.file_len());
    spk_file_reader.read_to_end(&mut spk_file_contents)?;

    Ok(spk_file_contents)
}
