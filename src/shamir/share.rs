//! Serileştirilebilir Pay (Share) veri yapısı ve bütünlük doğrulama.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CyopgError, Result};

/// Bir Shamir payının disk/ağ üzerindeki taşınabilir JSON formatı.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareRecord {
    pub version: u8,
    pub vault_id: String,
    pub index: u8,
    pub threshold: u8,
    pub total_shares: u8,
    pub label: String,
    pub data_b64: String,
    pub checksum_sha256: String,
}

impl ShareRecord {
    /// Ham Shamir payından doğrulanabilir bir `ShareRecord` oluşturur.
    pub fn new(
        vault_id: String,
        index: u8,
        threshold: u8,
        total_shares: u8,
        label: impl Into<String>,
        raw_data: &[u8],
    ) -> Self {
        let checksum_sha256 = compute_checksum(&vault_id, index, threshold, total_shares, raw_data);
        Self {
            version: 1,
            vault_id,
            index,
            threshold,
            total_shares,
            label: label.into(),
            data_b64: BASE64.encode(raw_data),
            checksum_sha256,
        }
    }

    /// Payı doğrular ve ham bayt dizisini (`(index, raw_data)`) döndürür.
    pub fn decode_and_verify(&self, expected_vault_id: &str) -> Result<(u8, Zeroizing<Vec<u8>>)> {
        if self.vault_id != expected_vault_id {
            return Err(CyopgError::VaultIdMismatch {
                expected: expected_vault_id.to_string(),
                found: self.vault_id.clone(),
            });
        }
        if self.version != 1 {
            return Err(CyopgError::InvalidShare {
                index: self.index,
                reason: format!("desteklenmeyen pay sürümü: {}", self.version),
            });
        }
        if self.index == 0 || self.index > self.total_shares {
            return Err(CyopgError::InvalidShare {
                index: self.index,
                reason: "geçersiz pay indeksi".into(),
            });
        }
        let raw = Zeroizing::new(BASE64.decode(&self.data_b64).map_err(|e| {
            CyopgError::InvalidShare {
                index: self.index,
                reason: format!("Base64 hatası: {e}"),
            }
        })?);
        let computed = compute_checksum(
            &self.vault_id,
            self.index,
            self.threshold,
            self.total_shares,
            &raw,
        );
        if computed != self.checksum_sha256 {
            return Err(CyopgError::InvalidShare {
                index: self.index,
                reason: "SHA-256 doğrulama özeti uyuşmuyor (kurcalanmış veya bozuk pay)".into(),
            });
        }
        Ok((self.index, raw))
    }
}

fn compute_checksum(
    vault_id: &str,
    index: u8,
    threshold: u8,
    total_shares: u8,
    raw_data: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"CYOPG-SHARE-V1");
    hasher.update(vault_id.as_bytes());
    hasher.update([index, threshold, total_shares]);
    hasher.update(raw_data);
    hex::encode(hasher.finalize())
}
