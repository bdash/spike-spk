//! Minimal read-only support for LUKS2 encrypted containers.
//!
//! Spike 3 split updates wrap the `SquashFS` image in a LUKS2 container. This module
//! implements just enough of the LUKS2 on-disk format to unlock a keyslot and decrypt
//! the data segment in memory: PBKDF2 keyslots, the LUKS1-style anti-forensic splitter,
//! PBKDF2 digests, and `aes-xts-plain64` encryption.

use std::collections::BTreeMap;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit};
use aes::{Aes128, Aes256};
use base64::Engine as _;
use rayon::prelude::*;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use xts_mode::{Xts128, get_tweak_default};

const MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const BINARY_HEADER_SIZE: usize = 4096;
const KEYSLOT_SECTOR_SIZE: usize = 512;
const IV_SECTOR_SIZE: usize = 512;

#[derive(Error, Debug)]
pub enum Error {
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

/// Returns true if `data` begins with a LUKS header.
pub fn is_luks(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

/// Decrypts the data segment of the LUKS2 container in `data`.
///
/// `key` is tried first as a keyslot passphrase (e.g. the contents of a key file),
/// and then as the raw volume key.
pub fn decrypt(data: &[u8], key: &[u8]) -> Result<Vec<u8>, Error> {
    let metadata = parse_header(data)?;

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
        .filter_map(|keyslot| unlock_keyslot(data, keyslot, key).transpose())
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

    decrypt_segment(data, segment, &volume_key)
}

fn parse_header(data: &[u8]) -> Result<Metadata, Error> {
    if data.len() < BINARY_HEADER_SIZE || !is_luks(data) {
        return Err(Error::InvalidHeader);
    }
    let version = u16::from_be_bytes([data[6], data[7]]);
    if version != 2 {
        return Err(Error::UnsupportedVersion(version));
    }
    let header_size = usize::try_from(u64::from_be_bytes(data[8..16].try_into().unwrap()))
        .map_err(|_| Error::InvalidHeader)?;
    let json_area = data
        .get(BINARY_HEADER_SIZE..header_size)
        .ok_or(Error::InvalidHeader)?;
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
    data: &[u8],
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

    let offset: usize = keyslot.area.offset.parse()?;
    let size: usize = keyslot.area.size.parse()?;
    let split_len = keyslot.key_size * keyslot.af.stripes;
    if split_len > size {
        return Err(Error::InvalidHeader);
    }
    // The keyslot area is encrypted in whole 512-byte sectors.
    let encrypted_len = split_len.div_ceil(KEYSLOT_SECTOR_SIZE) * KEYSLOT_SECTOR_SIZE;
    let mut split_key = data
        .get(offset..offset + encrypted_len)
        .ok_or(Error::InvalidHeader)?
        .to_vec();
    xts_decrypt(
        &keyslot.area.encryption,
        &area_key,
        &mut split_key,
        KEYSLOT_SECTOR_SIZE,
        0,
    )?;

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

fn decrypt_segment(data: &[u8], segment: &Segment, volume_key: &[u8]) -> Result<Vec<u8>, Error> {
    let offset: usize = segment.offset.parse()?;
    let iv_tweak: u128 = segment.iv_tweak.parse()?;
    let end = if segment.size == "dynamic" {
        data.len()
    } else {
        offset + segment.size.parse::<usize>()?
    };
    let mut plaintext = data.get(offset..end).ok_or(Error::InvalidHeader)?.to_vec();
    if plaintext.len() % segment.sector_size != 0 {
        return Err(Error::InvalidHeader);
    }

    // The IV counts 512-byte sectors even when the segment uses larger sectors
    // (i.e. dm-crypt's `iv_large_sectors` is not in effect).
    xts_decrypt(
        &segment.encryption,
        volume_key,
        &mut plaintext,
        segment.sector_size,
        iv_tweak,
    )?;
    Ok(plaintext)
}

fn xts_decrypt(
    encryption: &str,
    key: &[u8],
    data: &mut [u8],
    sector_size: usize,
    first_iv: u128,
) -> Result<(), Error> {
    if encryption != "aes-xts-plain64" {
        return Err(Error::Unsupported(format!("encryption {encryption}")));
    }
    match key.len() {
        32 => xts_decrypt_with::<Aes128>(key, data, sector_size, first_iv),
        64 => xts_decrypt_with::<Aes256>(key, data, sector_size, first_iv),
        n => Err(Error::Unsupported(format!("{}-bit XTS key", n * 8))),
    }
}

fn xts_decrypt_with<C>(
    key: &[u8],
    data: &mut [u8],
    sector_size: usize,
    first_iv: u128,
) -> Result<(), Error>
where
    C: BlockCipherEncrypt
        + BlockCipherDecrypt
        + BlockSizeUser<BlockSize = aes::cipher::consts::U16>
        + KeyInit
        + Sync,
{
    let (key_1, key_2) = key.split_at(key.len() / 2);
    let cipher_1 = C::new_from_slice(key_1).map_err(|_| Error::InvalidHeader)?;
    let cipher_2 = C::new_from_slice(key_2).map_err(|_| Error::InvalidHeader)?;
    let xts = Xts128::<C>::new(cipher_1, cipher_2);

    // IVs are always numbered in 512-byte units, regardless of the encryption sector size.
    let iv_step = (sector_size / IV_SECTOR_SIZE) as u128;
    data.par_chunks_mut(sector_size)
        .enumerate()
        .for_each(|(i, sector)| {
            let iv = first_iv + i as u128 * iv_step;
            xts.decrypt_sector(sector, get_tweak_default(iv));
        });
    Ok(())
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
        xts_decrypt("aes-xts-plain64", &[0; 32], &mut data, 32, 0).unwrap();
        assert_eq!(data, [0; 32]);
    }
}
