//! Şifreli payload ikili zarf formatı (`payload.cyopg`).
//!
//! Biçim:
//! ```text
//! [MAGIC: 5 byte "CYOPG"]
//! [VERSION: 1 byte (0x01)]
//! [HEADER_LEN: 4 byte little-endian u32]
//! [HEADER_JSON: HEADER_LEN byte]  <-- AAD'ye dahil edilir (değiştirilirse çözüm başarısız olur)
//! [NONCE: cipher.nonce_len() byte]
//! [CIPHERTEXT + POLY1305/GCM TAG: kalan byte'lar]
//! ```

use serde::{Deserialize, Serialize};

use crate::crypto::{decrypt_aead, encrypt_aead, generate_nonce, CipherKind, DEK_LEN};
use crate::error::{CyopgError, Result};
use zeroize::Zeroizing;

pub const PAYLOAD_MAGIC: &[u8; 5] = b"CYOPG";
pub const PAYLOAD_VERSION: u8 = 1;

/// Payload başlığında saklanan ve AAD olarak doğrulanan üstveriler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadHeader {
    pub version: u8,
    pub vault_id: String,
    pub cipher: CipherKind,
    pub threshold: u8,
    pub total_shares: u8,
    pub original_filename: String,
    pub original_size: u64,
    pub created_at: i64,
}

/// Düz veriyi şifreleyerek tam `payload.cyopg` bayt dizisini oluşturur.
pub fn seal_payload(
    header: &PayloadHeader,
    dek: &[u8; DEK_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let header_bytes = serde_json::to_vec(header)?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| CyopgError::InvalidPayload("başlık çok büyük".into()))?;

    let nonce = generate_nonce(header.cipher);
    let aad = build_aad(PAYLOAD_VERSION, &header_bytes);
    let ciphertext = encrypt_aead(header.cipher, dek, &nonce, &aad, plaintext)?;

    let mut out = Vec::with_capacity(
        PAYLOAD_MAGIC.len() + 1 + 4 + header_bytes.len() + nonce.len() + ciphertext.len(),
    );
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.push(PAYLOAD_VERSION);
    out.extend_from_slice(&header_len.to_le_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// `payload.cyopg` dosyasının sadece başlığını okur (DEK gerekmeden inceleme/status için).
pub fn parse_payload_header(blob: &[u8]) -> Result<PayloadHeader> {
    let (header, _, _, _) = split_payload(blob)?;
    Ok(header)
}

/// `payload.cyopg` bayt dizisini doğrular, çözer ve başlıkla birlikte düz veriyi döndürür.
pub fn open_payload(
    blob: &[u8],
    dek: &[u8; DEK_LEN],
) -> Result<(PayloadHeader, Zeroizing<Vec<u8>>)> {
    let (header, header_bytes, nonce, ciphertext) = split_payload(blob)?;
    let aad = build_aad(header.version, header_bytes);
    let plaintext = decrypt_aead(header.cipher, dek, nonce, &aad, ciphertext)?;
    Ok((header, plaintext))
}

fn split_payload(blob: &[u8]) -> Result<(PayloadHeader, &[u8], &[u8], &[u8])> {
    let min_prefix = PAYLOAD_MAGIC.len() + 1 + 4;
    if blob.len() < min_prefix {
        return Err(CyopgError::InvalidPayload("dosya çok kısa".into()));
    }
    if &blob[..5] != PAYLOAD_MAGIC {
        return Err(CyopgError::InvalidPayload(
            "geçersiz sihirli başlık (magic)".into(),
        ));
    }
    let version = blob[5];
    if version != PAYLOAD_VERSION {
        return Err(CyopgError::InvalidPayload(format!(
            "desteklenmeyen sürüm: {version}"
        )));
    }

    let header_len = u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]) as usize;
    let header_start = min_prefix;
    let header_end = header_start
        .checked_add(header_len)
        .ok_or_else(|| CyopgError::InvalidPayload("başlık uzunluğu taşması".into()))?;
    if blob.len() < header_end {
        return Err(CyopgError::InvalidPayload("başlık kesilmiş".into()));
    }

    let header_bytes = &blob[header_start..header_end];
    let header: PayloadHeader = serde_json::from_slice(header_bytes)
        .map_err(|e| CyopgError::InvalidPayload(format!("başlık JSON bozuk: {e}")))?;

    if header.version != version {
        return Err(CyopgError::InvalidPayload(
            "başlık sürümü çerçeve sürümüyle uyuşmuyor".into(),
        ));
    }

    let nonce_len = header.cipher.nonce_len();
    let nonce_end = header_end
        .checked_add(nonce_len)
        .ok_or_else(|| CyopgError::InvalidPayload("nonce uzunluğu taşması".into()))?;
    if blob.len() < nonce_end + 16 {
        return Err(CyopgError::InvalidPayload(
            "nonce veya authentication tag eksik".into(),
        ));
    }

    let nonce = &blob[header_end..nonce_end];
    let ciphertext = &blob[nonce_end..];
    Ok((header, header_bytes, nonce, ciphertext))
}

fn build_aad(version: u8, header_bytes: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PAYLOAD_MAGIC.len() + 1 + header_bytes.len());
    aad.extend_from_slice(PAYLOAD_MAGIC);
    aad.push(version);
    aad.extend_from_slice(header_bytes);
    aad
}
