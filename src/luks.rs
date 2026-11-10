//! Minimal read-only support for LUKS2 encrypted containers.
//!
//! Spike 3 split updates wrap an ext4 file system in a LUKS2 container. This module
//! implements just enough of the LUKS2 on-disk format to unlock a keyslot and read the
//! data segment, decrypting on demand: PBKDF2 keyslots, the LUKS1-style anti-forensic
//! splitter, PBKDF2 digests, and `aes-xts-plain64` encryption.

use std::{collections::BTreeMap, io};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit};
use aes::{Aes128, Aes256};
use base64::Engine as _;
use rayon::prelude::*;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use xts_mode::{Xts128, get_tweak_default};

use crate::split::SplitFile;

const MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const BINARY_HEADER_SIZE: usize = 4096;
const KEYSLOT_SECTOR_SIZE: usize = 512;
const IV_SECTOR_SIZE: usize = 512;
/// How much of the data segment is read and decrypted at a time.
const READ_WINDOW_SIZE: usize = 4 * 1024 * 1024;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Failed to read LUKS container: {0}")]
    IO(#[from] io::Error),
    #[error("LUKS header is truncated or malformed")]
    InvalidHeader,
    #[error("Unsupported LUKS version {0}")]
    UnsupportedVersion(u16),
    #[error("Failed to parse LUKS JSON metadata: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Invalid base64 in LUKS metadata: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("Invalid number in LUKS metadata: {0}")]
    Number(#[from] std::num::ParseIntError),
    #[error("Unsupported LUKS feature: {0}")]
    Unsupported(String),
    #[error("LUKS container has no data segment")]
    NoSegment,
    #[error("The provided key does not unlock this LUKS container")]
    WrongKey,
}

#[derive(Debug, Deserialize)]
struct Metadata {
    keyslots: BTreeMap<String, Keyslot>,
    segments: BTreeMap<String, Segment>,
    digests: BTreeMap<String, DigestInfo>,
}

#[derive(Debug, Deserialize)]
struct Keyslot {
    #[serde(rename = "type")]
    type_: String,
    key_size: usize,
    af: AntiForensic,
    area: KeyslotArea,
    kdf: Kdf,
}

#[derive(Debug, Deserialize)]
struct AntiForensic {
    #[serde(rename = "type")]
    type_: String,
    stripes: usize,
    hash: String,
}

#[derive(Debug, Deserialize)]
struct KeyslotArea {
    #[serde(rename = "type")]
    type_: String,
    offset: String,
    size: String,
    encryption: String,
    key_size: usize,
}

#[derive(Debug, Deserialize)]
struct Kdf {
    #[serde(rename = "type")]
    type_: String,
    hash: Option<String>,
    iterations: Option<u32>,
    salt: String,
}

#[derive(Debug, Deserialize)]
struct Segment {
    #[serde(rename = "type")]
    type_: String,
    offset: String,
    size: String,
    iv_tweak: String,
    encryption: String,
    sector_size: usize,
}

#[derive(Debug, Deserialize)]
struct DigestInfo {
    #[serde(rename = "type")]
    type_: String,
    segments: Vec<String>,
    hash: String,
    iterations: u32,
    salt: String,
    digest: String,
}

/// Returns true if `file` begins with a LUKS header.
pub(crate) fn is_luks(file: &SplitFile) -> io::Result<bool> {
    file.starts_with(MAGIC)
}

/// An unlocked LUKS2 container whose data segment is decrypted on demand.
pub(crate) struct Volume {
    source: SplitFile,
    cipher: XtsCipher,
    segment_offset: u64,
    segment_len: u64,
    sector_size: usize,
    iv_tweak: u128,
    /// The most recently decrypted part of the data segment, and its offset within the segment.
    window: Vec<u8>,
    window_start: u64,
}

impl Volume {
    /// Unlocks the LUKS2 container in `source`.
    ///
    /// `key` is tried first as a keyslot passphrase (e.g. the contents of a key file),
    /// and then as the raw volume key.
    pub(crate) fn open(source: SplitFile, key: &[u8]) -> Result<Self, Error> {
        let metadata = parse_header(&source)?;

        let (segment_id, segment) = metadata
            .segments
            .iter()
            .find(|(_, s)| s.type_ == "crypt")
            .ok_or(Error::NoSegment)?;
        let digest = metadata
            .digests
            .values()
            .find(|d| d.segments.contains(segment_id))
            .ok_or(Error::NoSegment)?;

        let volume_key = metadata
            .keyslots
            .values()
            .filter_map(|keyslot| unlock_keyslot(&source, keyslot, key).transpose())
            .find_map(|volume_key| match volume_key {
                Ok(vk) => match verify_digest(digest, &vk) {
                    Ok(true) => Some(Ok(vk)),
                    Ok(false) => None,
                    Err(err) => Some(Err(err)),
                },
                Err(err) => Some(Err(err)),
            })
            .transpose()?;

        let volume_key = match volume_key {
            Some(vk) => vk,
            None if verify_digest(digest, key)? => key.to_vec(),
            None => return Err(Error::WrongKey),
        };

        let segment_offset: u64 = segment.offset.parse()?;
        let segment_len = if segment.size == "dynamic" {
            source
                .len()
                .checked_sub(segment_offset)
                .ok_or(Error::InvalidHeader)?
        } else {
            segment.size.parse()?
        };
        if !segment.sector_size.is_multiple_of(IV_SECTOR_SIZE)
            || !READ_WINDOW_SIZE.is_multiple_of(segment.sector_size)
            || !segment_len.is_multiple_of(segment.sector_size as u64)
            || segment_offset + segment_len > source.len()
        {
            return Err(Error::InvalidHeader);
        }

        Ok(Self {
            cipher: XtsCipher::new(&segment.encryption, &volume_key)?,
            segment_offset,
            segment_len,
            sector_size: segment.sector_size,
            iv_tweak: segment.iv_tweak.parse()?,
            source,
            window: Vec::new(),
            window_start: 0,
        })
    }

    /// Reads and decrypts the window of the data segment that contains `position`.
    fn load_window(&mut self, position: u64) -> io::Result<()> {
        let window_size = READ_WINDOW_SIZE as u64;
        let start = position / window_size * window_size;
        let len = window_size.min(self.segment_len - start);

        // The length is bounded by `READ_WINDOW_SIZE`.
        #[allow(clippy::cast_possible_truncation)]
        self.window.resize(len as usize, 0);
        self.window_start = start;
        if let Err(err) = self
            .source
            .read_exact_at(&mut self.window, self.segment_offset + start)
        {
            self.window.clear();
            return Err(err);
        }

        // The IV counts 512-byte sectors even when the segment uses larger sectors
        // (i.e. dm-crypt's `iv_large_sectors` is not in effect).
        let first_iv = self.iv_tweak + u128::from(start / IV_SECTOR_SIZE as u64);
        self.cipher
            .decrypt(&mut self.window, self.sector_size, first_iv);
        Ok(())
    }

    fn window_contains(&self, position: u64) -> bool {
        position >= self.window_start && position - self.window_start < self.window.len() as u64
    }
}

impl ext4_view::Ext4Read for Volume {
    fn read(
        &mut self,
        start_byte: u64,
        mut dst: &mut [u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        if start_byte.saturating_add(dst.len() as u64) > self.segment_len {
            return Err(Box::new(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }

        let mut position = start_byte;
        while !dst.is_empty() {
            if !self.window_contains(position) {
                self.load_window(position)?;
            }
            // Bounded by the window length, which is at most `READ_WINDOW_SIZE`.
            #[allow(clippy::cast_possible_truncation)]
            let offset = (position - self.window_start) as usize;
            let n = dst.len().min(self.window.len() - offset);
            dst[..n].copy_from_slice(&self.window[offset..offset + n]);
            dst = &mut dst[n..];
            position += n as u64;
        }
        Ok(())
    }
}

fn parse_header(source: &SplitFile) -> Result<Metadata, Error> {
    let mut binary_header = vec![0; BINARY_HEADER_SIZE];
    source.read_exact_at(&mut binary_header, 0)?;
    if !binary_header.starts_with(MAGIC) {
        return Err(Error::InvalidHeader);
    }
    let version = u16::from_be_bytes([binary_header[6], binary_header[7]]);
    if version != 2 {
        return Err(Error::UnsupportedVersion(version));
    }
    let header_size = usize::try_from(u64::from_be_bytes(binary_header[8..16].try_into().unwrap()))
        .map_err(|_| Error::InvalidHeader)?;
    // The JSON area is at most a few MiB; anything larger indicates a corrupt header.
    if !(BINARY_HEADER_SIZE..=4 * 1024 * 1024).contains(&header_size) {
        return Err(Error::InvalidHeader);
    }

    let mut json_area = vec![0; header_size - BINARY_HEADER_SIZE];
    source.read_exact_at(&mut json_area, BINARY_HEADER_SIZE as u64)?;
    let json_len = json_area
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(json_area.len());
    Ok(serde_json::from_slice(&json_area[..json_len])?)
}

fn decode_base64(s: &str) -> Result<Vec<u8>, Error> {
    Ok(base64::engine::general_purpose::STANDARD.decode(s)?)
}

fn require_sha256(hash: &str) -> Result<(), Error> {
    if hash == "sha256" {
        Ok(())
    } else {
        Err(Error::Unsupported(format!("hash {hash}")))
    }
}

/// Attempts to recover the volume key from `keyslot` using `passphrase`.
///
/// The returned key still needs to be checked against the digest, since a wrong
/// passphrase simply yields garbage.
fn unlock_keyslot(
    source: &SplitFile,
    keyslot: &Keyslot,
    passphrase: &[u8],
) -> Result<Option<Vec<u8>>, Error> {
    if keyslot.type_ != "luks2" || keyslot.area.type_ != "raw" {
        return Ok(None);
    }
    if keyslot.kdf.type_ != "pbkdf2" {
        return Err(Error::Unsupported(format!("KDF {}", keyslot.kdf.type_)));
    }
    if keyslot.af.type_ != "luks1" {
        return Err(Error::Unsupported(format!("AF {}", keyslot.af.type_)));
    }
    require_sha256(keyslot.kdf.hash.as_deref().unwrap_or_default())?;
    require_sha256(&keyslot.af.hash)?;

    let salt = decode_base64(&keyslot.kdf.salt)?;
    let iterations = keyslot.kdf.iterations.ok_or(Error::InvalidHeader)?;
    let mut area_key = vec![0u8; keyslot.area.key_size];
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase, &salt, iterations, &mut area_key);

    let offset: u64 = keyslot.area.offset.parse()?;
    let size: usize = keyslot.area.size.parse()?;
    let split_len = keyslot.key_size * keyslot.af.stripes;
    if split_len > size || keyslot.af.stripes == 0 {
        return Err(Error::InvalidHeader);
    }
    // The keyslot area is encrypted in whole 512-byte sectors.
    let encrypted_len = split_len.div_ceil(KEYSLOT_SECTOR_SIZE) * KEYSLOT_SECTOR_SIZE;
    let mut split_key = vec![0; encrypted_len];
    source.read_exact_at(&mut split_key, offset)?;
    XtsCipher::new(&keyslot.area.encryption, &area_key)?.decrypt(
        &mut split_key,
        KEYSLOT_SECTOR_SIZE,
        0,
    );

    Ok(Some(af_merge(
        &split_key[..split_len],
        keyslot.key_size,
        keyslot.af.stripes,
    )))
}

fn verify_digest(digest: &DigestInfo, volume_key: &[u8]) -> Result<bool, Error> {
    if digest.type_ != "pbkdf2" {
        return Err(Error::Unsupported(format!("digest {}", digest.type_)));
    }
    require_sha256(&digest.hash)?;
    let salt = decode_base64(&digest.salt)?;
    let expected = decode_base64(&digest.digest)?;
    let mut actual = vec![0u8; expected.len()];
    pbkdf2::pbkdf2_hmac::<Sha256>(volume_key, &salt, digest.iterations, &mut actual);
    Ok(actual == expected)
}

/// Merges the stripes produced by the LUKS anti-forensic splitter back into the key.
fn af_merge(split: &[u8], key_size: usize, stripes: usize) -> Vec<u8> {
    let mut d = vec![0u8; key_size];
    let (rest, last) = split.split_at((stripes - 1) * key_size);
    for stripe in rest.chunks_exact(key_size) {
        for (d, s) in d.iter_mut().zip(stripe) {
            *d ^= s;
        }
        d = diffuse(&d);
    }
    d.iter().zip(last).map(|(d, s)| d ^ s).collect()
}

fn diffuse(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    for (i, block) in (0u32..).zip(input.chunks(Sha256::output_size())) {
        let mut hasher = Sha256::new();
        hasher.update(i.to_be_bytes());
        hasher.update(block);
        output.extend_from_slice(&hasher.finalize()[..block.len()]);
    }
    output
}

/// AES-XTS with either a 256-bit (AES-128) or 512-bit (AES-256) key.
// Only one instance exists per open volume, so the variants' size difference is irrelevant.
#[allow(clippy::large_enum_variant)]
enum XtsCipher {
    Aes128(Xts128<Aes128>),
    Aes256(Xts128<Aes256>),
}

impl XtsCipher {
    fn new(encryption: &str, key: &[u8]) -> Result<Self, Error> {
        if encryption != "aes-xts-plain64" {
            return Err(Error::Unsupported(format!("encryption {encryption}")));
        }
        match key.len() {
            32 => Ok(Self::Aes128(make_xts(key)?)),
            64 => Ok(Self::Aes256(make_xts(key)?)),
            n => Err(Error::Unsupported(format!("{}-bit XTS key", n * 8))),
        }
    }

    /// Decrypts `data` in place. `first_iv` is the IV of the first sector, in 512-byte units.
    fn decrypt(&self, data: &mut [u8], sector_size: usize, first_iv: u128) {
        match self {
            Self::Aes128(xts) => decrypt_sectors(xts, data, sector_size, first_iv),
            Self::Aes256(xts) => decrypt_sectors(xts, data, sector_size, first_iv),
        }
    }
}

fn make_xts<C>(key: &[u8]) -> Result<Xts128<C>, Error>
where
    C: BlockCipherEncrypt
        + BlockCipherDecrypt
        + BlockSizeUser<BlockSize = aes::cipher::consts::U16>
        + KeyInit,
{
    let (key_1, key_2) = key.split_at(key.len() / 2);
    let cipher_1 = C::new_from_slice(key_1).map_err(|_| Error::InvalidHeader)?;
    let cipher_2 = C::new_from_slice(key_2).map_err(|_| Error::InvalidHeader)?;
    Ok(Xts128::new(cipher_1, cipher_2))
}

fn decrypt_sectors<C>(xts: &Xts128<C>, data: &mut [u8], sector_size: usize, first_iv: u128)
where
    C: BlockCipherEncrypt
        + BlockCipherDecrypt
        + BlockSizeUser<BlockSize = aes::cipher::consts::U16>
        + Sync,
{
    // IVs are always numbered in 512-byte units, regardless of the encryption sector size.
    let iv_step = (sector_size / IV_SECTOR_SIZE) as u128;
    data.par_chunks_mut(sector_size)
        .enumerate()
        .for_each(|(i, sector)| {
            let iv = first_iv + i as u128 * iv_step;
            xts.decrypt_sector(sector, get_tweak_default(iv));
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IEEE 1619-2007 XTS-AES-128 test vector 1.
    #[test]
    fn xts_aes128_vector_1() {
        let mut data = [
            0x91, 0x7c, 0xf6, 0x9e, 0xbd, 0x68, 0xb2, 0xec, 0x9b, 0x9f, 0xe9, 0xa3, 0xea, 0xdd,
            0xa6, 0x92, 0xcd, 0x43, 0xd2, 0xf5, 0x95, 0x98, 0xed, 0x85, 0x8c, 0x02, 0xc2, 0x65,
            0x2f, 0xbf, 0x92, 0x2e,
        ];
        XtsCipher::new("aes-xts-plain64", &[0; 32])
            .unwrap()
            .decrypt(&mut data, 32, 0);
        assert_eq!(data, [0; 32]);
    }
}
