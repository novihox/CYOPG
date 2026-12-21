//! Merkezi hata tanımları (Türkçe kullanıcı dostu mesajlarla).
//! Bu hata türleri, kullanıcıya gösterilecek mesajları içerir ve
//! hata ayıklama için gerekli bilgileri sağlar. Hata mesajları, kullanıcıya
//! anlaşılır ve yönlendirici bilgiler sunacak şekilde tasarlanmıştır.
use std::io;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CyopgError {
    #[error("Girdi/çıktı hatası ({path}): {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("JSON serileştirme/okuma hatası: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Base64 çözümleme hatası: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("Desteklenmeyen şifreleme algoritması: {0}")]
    UnsupportedCipher(String),

    #[error("Şifreleme başarısız oldu")]
    EncryptionFailed,

    #[error("Şifre çözme başarısız oldu (yanlış anahtar, bozuk veri veya kurcalanmış başlık)")]
    DecryptionFailed,

    #[error("Geçersiz payload zarfı: {0}")]
    InvalidPayload(String),

    #[error("Geçersiz Shamir parametresi: {0}")]
    InvalidShamirParam(String),

    #[error("Yetersiz pay (share): en az {required} gerekli, {available} kullanılabilir durumda")]
    InsufficientShares { required: u8, available: usize },

    #[error("Geçersiz veya kurcalanmış pay (share #{index}): {reason}")]
    InvalidShare { index: u8, reason: String },

    #[error("Kasa kimliği (vault_id) uyuşmuyor: beklenen {expected}, bulunan {found}")]
    VaultIdMismatch { expected: String, found: String },

    #[error("Pay henüz kilitli ({label}): {reason}")]
    ShareLocked { label: String, reason: String },

    #[error("Kasa zaten mevcut ve boş değil: {0}")]
    VaultAlreadyExists(PathBuf),

    #[error("Geçersiz yapılandırma: {0}")]
    InvalidConfig(String),
}

pub type Result<T> = std::result::Result<T, CyopgError>;

pub fn io_err(path: impl Into<PathBuf>, source: io::Error) -> CyopgError {
    CyopgError::Io {
        path: path.into(),
        source,
    }
}
