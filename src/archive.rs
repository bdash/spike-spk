//! Support for updates distributed inside `.zip` archives.
//!
//! Zip entries are typically deflate-compressed, which doesn't allow random access, so the
//! update's files are decompressed to a directory before being opened.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufWriter, Write as _},
    path::{Path, PathBuf},
};

use rayon::prelude::*;
use thiserror::Error;
use zip::{CompressionMethod, ZipArchive};

#[derive(Error, Debug)]
pub enum Error {
    #[error("Failed to read file: {0}")]
    IO(#[from] io::Error),
    #[error("Failed to read zip archive: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("Zip archive does not contain an update (.spk or .spk.NNN.NNN files)")]
    NoUpdate,
    #[error("Zip archive contains more than one update: {0}")]
    MultipleUpdates(String),
    #[error("Zip archive contains more than one file named {0}")]
    DuplicateName(String),
    #[error("Split update in zip archive has no first part ({0}.000)")]
    MissingFirstPart(String),
    #[error("Zip entry {name} uses unsupported compression method {method}")]
    UnsupportedCompression { name: String, method: String },
}

/// What kind of update file a zip entry holds.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum UpdateFile {
    /// A complete `.spk` file.
    Single,
    /// A part of a split update, `<stem>.spk.NNN.NNN`; holds `<stem>.spk.NNN`.
    SplitPart(String),
}

fn classify(name: &str) -> Option<UpdateFile> {
    let is_number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());

    let path = Path::new(name);
    match path.extension()?.to_str()? {
        "spk" => Some(UpdateFile::Single),
        part if is_number(part) => {
            let group = path.file_stem()?.to_str()?;
            let group_path = Path::new(group);
            let is_split = group_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(is_number)
                && group_path
                    .file_stem()
                    .and_then(|s| Path::new(s).extension())
                    .is_some_and(|e| e == "spk");
            is_split.then(|| UpdateFile::SplitPart(group.to_string()))
        }
        _ => None,
    }
}

/// Decompresses the update contained in the zip archive at `zip_path` into `directory`.
///
/// Returns the path to pass to [`crate::SPKFile::open`]: either the `.spk` file, or the
/// first part of a split update.
pub(crate) fn extract_update(zip_path: &Path, directory: &Path) -> Result<PathBuf, Error> {
    let mut archive = ZipArchive::new(File::open(zip_path)?)?;

    // Find the entries that make up an update, keyed by the update they belong to.
    let mut updates: BTreeMap<UpdateFile, Vec<(usize, String)>> = BTreeMap::new();
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index)?;
        if entry.is_dir() {
            continue;
        }
        // Only the file name is used, so entries can't be written outside `directory`.
        let Some(name) = entry
            .enclosed_name()
            .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
        else {
            continue;
        };
        let Some(kind) = classify(&name) else {
            continue;
        };
        if !matches!(
            entry.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            return Err(Error::UnsupportedCompression {
                name,
                method: format!("{:?}", entry.compression()),
            });
        }
        updates.entry(kind).or_default().push((index, name));
    }

    let mut updates = updates.into_iter();
    let (kind, entries) = match (updates.next(), updates.next()) {
        (None, _) => return Err(Error::NoUpdate),
        (Some((UpdateFile::Single, entries)), None) if entries.len() > 1 => {
            let names: Vec<_> = entries.into_iter().map(|(_, name)| name).collect();
            return Err(Error::MultipleUpdates(names.join(", ")));
        }
        (Some(update), None) => update,
        (Some(first), Some(second)) => {
            let describe = |(kind, entries): &(UpdateFile, Vec<(usize, String)>)| match kind {
                UpdateFile::Single => entries[0].1.clone(),
                UpdateFile::SplitPart(group) => format!("{group}.*"),
            };
            return Err(Error::MultipleUpdates(format!(
                "{}, {}",
                describe(&first),
                describe(&second)
            )));
        }
    };

    let mut names: Vec<&str> = entries.iter().map(|(_, name)| name.as_str()).collect();
    names.sort_unstable();
    if let Some(duplicate) = names.windows(2).find(|w| w[0] == w[1]) {
        return Err(Error::DuplicateName(duplicate[0].to_string()));
    }

    let open_path = match &kind {
        UpdateFile::Single => directory.join(&entries[0].1),
        UpdateFile::SplitPart(group) => {
            let first = format!("{group}.000");
            if !names.contains(&first.as_str()) {
                return Err(Error::MissingFirstPart(group.clone()));
            }
            directory.join(first)
        }
    };

    // Each part is decompressed independently, so do them in parallel.
    entries.par_iter().try_for_each(|(index, name)| {
        let mut archive = ZipArchive::new(File::open(zip_path)?)?;
        let mut entry = archive.by_index(*index)?;
        let mut output = BufWriter::with_capacity(1024 * 1024, File::create(directory.join(name))?);
        // Reading the entry to the end also verifies its CRC.
        io::copy(&mut entry, &mut output)?;
        output.flush()?;
        Ok::<_, Error>(())
    })?;

    Ok(open_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_update_files() {
        assert_eq!(classify("game-1_0_0.spk"), Some(UpdateFile::Single));
        assert_eq!(
            classify("game-1_0_0_spike3.spk.007.003"),
            Some(UpdateFile::SplitPart("game-1_0_0_spike3.spk.007".into()))
        );
        assert_eq!(classify("readme.txt"), None);
        assert_eq!(classify("game.spk.007"), None);
        assert_eq!(classify("game.bin.007.000"), None);
        assert_eq!(classify("game.spk.x07.000"), None);
    }
}
