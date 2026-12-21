//! Share 1: Cihaz (Device) adaptörü.
//!
//! Payı yerel kasa dizinindeki `shares/share1_device/share.json` dosyasında saklar.
//! (İleride Windows DPAPI / macOS Keychain / Linux Secret Service desteği eklenebilir.)

use std::path::PathBuf;

use crate::error::Result;
use crate::shamir::share::ShareRecord;
use crate::storage::{read_json, write_json_pretty, ShareAdapter, ShareKind, ShareStatus};

pub struct DeviceAdapter {
    index: u8,
    kind: ShareKind,
    share_path: PathBuf,
}

impl DeviceAdapter {
    pub fn new(index: u8, kind: ShareKind, dir: PathBuf) -> Self {
        Self {
            index,
            kind,
            share_path: dir.join("share.json"),
        }
    }

    pub fn path(&self) -> &PathBuf {
        &self.share_path
    }
}

impl ShareAdapter for DeviceAdapter {
    fn index(&self) -> u8 {
        self.index
    }

    fn kind(&self) -> ShareKind {
        self.kind
    }

    fn store(&self, share: &ShareRecord, _now: i64) -> Result<()> {
        write_json_pretty(&self.share_path, share)
    }

    fn status(&self, _now: i64) -> ShareStatus {
        let available = self.share_path.exists();
        ShareStatus {
            index: self.index,
            kind: self.kind,
            label: self.kind.display_name().into(),
            location: self.share_path.display().to_string(),
            mode: "yerel".into(),
            available,
            detail: if available {
                "Mevcut ve okunabilir".into()
            } else {
                "Pay dosyası bulunamadı".into()
            },
        }
    }

    fn load(&self, expected_vault_id: &str, _now: i64) -> Result<ShareRecord> {
        let share: ShareRecord = read_json(&self.share_path)?;
        let _ = share.decode_and_verify(expected_vault_id)?;
        Ok(share)
    }
}
