//! 5 pay (share) adaptörü için modüler depolama katmanı.
//!
//! Her adaptör aynı `ShareAdapter` arayüzünü uygular:
//! 1. **Device** (`share1_device`): Yerel cihaz deposu
//! 2. **Usb** (`share2_usb`): Çıkarılabilir USB sürücü yolu (veya simülasyon dizini)
//! 3. **Cloud** (`share3_cloud`): Bulut deposu simülasyonu (ileride S3/Drive/WebDAV)
//! 4. **Timelock** (`share4_timelock`): Zamana kilitli pay (ileride drand/tlock)
//! 5. **Escrow** (`share5_escrow`): Dead-Man Escrow / hareketsizlik emaneti simülasyonu

pub mod cloud;
pub mod device;
pub mod escrow;
pub mod timelock;
pub mod usb;

use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{decrypt_aead, encrypt_aead, generate_dek, generate_nonce, CipherKind};
use crate::error::{io_err, CyopgError, Result};
use crate::shamir::share::ShareRecord;

/// Standart 5 pay rolü.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShareKind {
    Device,
    Usb,
    Cloud,
    Timelock,
    Escrow,
    Extra,
}

impl ShareKind {
    /// 1-tabanlı Shamir indeksine göre varsayılan pay türünü döndürür.
    pub fn from_index(index: u8) -> Self {
        match index {
            1 => ShareKind::Device,
            2 => ShareKind::Usb,
            3 => ShareKind::Cloud,
            4 => ShareKind::Timelock,
            5 => ShareKind::Escrow,
            _ => ShareKind::Extra,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            ShareKind::Device => "Cihaz (Device)",
            ShareKind::Usb => "USB Sürücü",
            ShareKind::Cloud => "Bulut (Cloud - Simülasyon)",
            ShareKind::Timelock => "Zaman Kilidi (Timelock - Simülasyon)",
            ShareKind::Escrow => "Dead-Man Escrow (Simülasyon)",
            ShareKind::Extra => "Ek Pay (Extra)",
        }
    }

    pub fn dir_name(self, index: u8) -> String {
        match self {
            ShareKind::Device => "share1_device".into(),
            ShareKind::Usb => "share2_usb".into(),
            ShareKind::Cloud => "share3_cloud".into(),
            ShareKind::Timelock => "share4_timelock".into(),
            ShareKind::Escrow => "share5_escrow".into(),
            ShareKind::Extra => format!("share{index}_extra"),
        }
    }
}

/// Bir adaptörün anlık durum bilgisi.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareStatus {
    pub index: u8,
    pub kind: ShareKind,
    pub label: String,
    pub location: String,
    pub mode: String,
    /// Pay şu an okunabilir ve kurtarmada kullanılabilir mi?
    pub available: bool,
    /// Türkçe durum açıklaması.
    pub detail: String,
}

/// Tüm pay depolama adaptörlerinin ortak arayüzü.
pub trait ShareAdapter {
    fn index(&self) -> u8;
    fn kind(&self) -> ShareKind;
    fn store(&self, share: &ShareRecord, now: i64) -> Result<()>;
    fn status(&self, now: i64) -> ShareStatus;
    fn load(&self, expected_vault_id: &str, now: i64) -> Result<ShareRecord>;
}

/// Simülasyon modunda kilitli payları diskte düz JSON yerine şifreli zarf olarak saklar.
///
/// NOT: Bu yerel simülasyonda kilit anahtarı ilgili politika dosyasında tutulur.
/// Gerçek üretim ortamında Share 4 için **drand tlock** (kriptografik zaman kilidi),
/// Share 5 için bağımsız bir emanet sunucusu / çoklu onaylayıcı / akıllı kontrat kullanılmalıdır.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimLockedEnvelope {
    pub simulation: bool,
    pub cipher: CipherKind,
    pub key_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

pub fn seal_sim_envelope(share: &ShareRecord, context_aad: &[u8]) -> Result<SimLockedEnvelope> {
    let plaintext = serde_json::to_vec(share)?;
    let key = generate_dek();
    let cipher = CipherKind::XChaCha20Poly1305;
    let nonce = generate_nonce(cipher);
    let ciphertext = encrypt_aead(cipher, &key, &nonce, context_aad, &plaintext)?;

    Ok(SimLockedEnvelope {
        simulation: true,
        cipher,
        key_b64: BASE64.encode(&*key),
        nonce_b64: BASE64.encode(&nonce),
        ciphertext_b64: BASE64.encode(&ciphertext),
    })
}

pub fn open_sim_envelope(
    env: &SimLockedEnvelope,
    context_aad: &[u8],
    expected_vault_id: &str,
) -> Result<ShareRecord> {
    let key_bytes = Zeroizing::new(BASE64.decode(&env.key_b64)?);
    if key_bytes.len() != 32 {
        return Err(CyopgError::InvalidPayload(
            "simülasyon zarf anahtarı 32 byte değil".into(),
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&key_bytes);

    let nonce = BASE64.decode(&env.nonce_b64)?;
    let ciphertext = BASE64.decode(&env.ciphertext_b64)?;
    let plaintext = decrypt_aead(env.cipher, &key, &nonce, context_aad, &ciphertext)?;
    let share: ShareRecord = serde_json::from_slice(&plaintext)?;
    // Bütünlük ve vault_id doğrulamasını hemen yap.
    let _ = share.decode_and_verify(expected_vault_id)?;
    Ok(share)
}

pub fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(path, bytes).map_err(|e| io_err(path, e))?;
    Ok(())
}

pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).map_err(|e| io_err(path, e))?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn share_subdir(vault_dir: &Path, kind: ShareKind, index: u8) -> PathBuf {
    vault_dir.join("shares").join(kind.dir_name(index))
}

/// Bir zaman damgasını (Unix saniye) okunabilir UTC RFC3339 metnine çevirir.
pub fn format_timestamp(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| ts.to_string())
}

/// Kalan süreyi Türkçe okunabilir hale getirir.
pub fn format_duration(seconds: i64) -> String {
    let s = seconds.max(0);
    let days = s / 86_400;
    let hours = (s % 86_400) / 3_600;
    let mins = (s % 3_600) / 60;
    let secs = s % 60;
    if days > 0 {
        format!("{days} gün {hours} saat {mins} dk")
    } else if hours > 0 {
        format!("{hours} saat {mins} dk {secs} sn")
    } else if mins > 0 {
        format!("{mins} dk {secs} sn")
    } else {
        format!("{secs} sn")
    }
}
