//! Çekirdek simetrik şifreleme katmanı (AEAD).
//!
//! Desteklenen algoritmalar:
//! - AES-256-GCM (12 byte nonce, 16 byte authentication tag)
//! - XChaCha20-Poly1305 (24 byte nonce, 16 byte authentication tag)
//!
//! Tüm DEK (Data Encryption Key) değerleri 32 byte (256-bit) olarak üretilir ve
//! bellekten silinmesi için `Zeroizing<[u8; 32]>` içinde tutulur.

pub mod payload;

use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clap::ValueEnum;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{CyopgError, Result};

/// Veri şifreleme anahtarı boyutu (256-bit = 32 byte).
pub const DEK_LEN: usize = 32;

/// Şifreleme algoritması seçimi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum CipherKind {
    #[value(name = "aes-256-gcm")]
    Aes256Gcm,
    #[value(name = "xchacha20-poly1305")]
    XChaCha20Poly1305,
}

impl CipherKind {
    /// Algoritmanın benzersiz ikili kimliği (payload başlığında saklanır).
    pub fn id(self) -> u8 {
        match self {
            CipherKind::Aes256Gcm => 1,
            CipherKind::XChaCha20Poly1305 => 2,
        }
    }

    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(CipherKind::Aes256Gcm),
            2 => Ok(CipherKind::XChaCha20Poly1305),
            other => Err(CyopgError::UnsupportedCipher(format!("id={other}"))),
        }
    }

    /// Algoritmaya göre rastgele üretilecek nonce uzunluğu (byte).
    pub fn nonce_len(self) -> usize {
        match self {
            CipherKind::Aes256Gcm => 12,
            CipherKind::XChaCha20Poly1305 => 24,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            CipherKind::Aes256Gcm => "AES-256-GCM",
            CipherKind::XChaCha20Poly1305 => "XChaCha20-Poly1305",
        }
    }
}

/// İşletim sistemi CSPRNG kaynağı ile 32 byte rastgele DEK üretir.
pub fn generate_dek() -> Zeroizing<[u8; DEK_LEN]> {
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    OsRng.fill_bytes(&mut *dek);
    dek
}

/// Algoritmaya uygun uzunlukta rastgele nonce üretir.
pub fn generate_nonce(cipher: CipherKind) -> Vec<u8> {
    let mut nonce = vec![0u8; cipher.nonce_len()];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Rastgele 16 byte (32 hex karakter) kasa kimliği (vault_id) üretir.
pub fn generate_vault_id() -> String {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    hex::encode(id)
}

/// Veriyi verilen DEK, nonce ve AAD (ilişkili doğrulanmış veri) ile şifreler.
pub fn encrypt_aead(
    cipher: CipherKind,
    dek: &[u8; DEK_LEN],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != cipher.nonce_len() {
        return Err(CyopgError::InvalidPayload(format!(
            "beklenen nonce uzunluğu {}, gelen {}",
            cipher.nonce_len(),
            nonce.len()
        )));
    }

    let msg = AeadPayload {
        msg: plaintext,
        aad,
    };

    match cipher {
        CipherKind::Aes256Gcm => {
            let aead = Aes256Gcm::new_from_slice(dek).map_err(|_| CyopgError::EncryptionFailed)?;
            let nonce = AesNonce::from_slice(nonce);
            aead.encrypt(nonce, msg)
                .map_err(|_| CyopgError::EncryptionFailed)
        }
        CipherKind::XChaCha20Poly1305 => {
            let aead =
                XChaCha20Poly1305::new_from_slice(dek).map_err(|_| CyopgError::EncryptionFailed)?;
            let nonce = XNonce::from_slice(nonce);
            aead.encrypt(nonce, msg)
                .map_err(|_| CyopgError::EncryptionFailed)
        }
    }
}

/// Şifreli veriyi verilen DEK, nonce ve AAD ile çözer ve bütünlüğünü doğrular.
pub fn decrypt_aead(
    cipher: CipherKind,
    dek: &[u8; DEK_LEN],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != cipher.nonce_len() {
        return Err(CyopgError::InvalidPayload(format!(
            "beklenen nonce uzunluğu {}, gelen {}",
            cipher.nonce_len(),
            nonce.len()
        )));
    }

    let msg = AeadPayload {
        msg: ciphertext,
        aad,
    };

    let plaintext = match cipher {
        CipherKind::Aes256Gcm => {
            let aead = Aes256Gcm::new_from_slice(dek).map_err(|_| CyopgError::DecryptionFailed)?;
            let nonce = AesNonce::from_slice(nonce);
            aead.decrypt(nonce, msg)
                .map_err(|_| CyopgError::DecryptionFailed)?
        }
        CipherKind::XChaCha20Poly1305 => {
            let aead =
                XChaCha20Poly1305::new_from_slice(dek).map_err(|_| CyopgError::DecryptionFailed)?;
            let nonce = XNonce::from_slice(nonce);
            aead.decrypt(nonce, msg)
                .map_err(|_| CyopgError::DecryptionFailed)?
        }
    };

    Ok(Zeroizing::new(plaintext))
}
