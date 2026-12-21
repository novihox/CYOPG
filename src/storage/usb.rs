//! Share 2: USB adaptörü.
//!
//! Kullanıcı `--usb-dir <YOL>` verirse pay doğrudan gerçek çıkarılabilir USB sürücüye
//! yazılır/oradan okunur. Verilmezse yerel simülasyon dizini (`shares/share2_usb/`) kullanılır.

use std::path::PathBuf;

use crate::error::Result;
use crate::shamir::share::ShareRecord;
use crate::storage::{read_json, write_json_pretty, ShareAdapter, ShareKind, ShareStatus};

pub struct UsbAdapter {
    index: u8,
    share_path: PathBuf,
    is_external: bool,
}

impl UsbAdapter {
    pub fn new(index: u8, default_dir: PathBuf, usb_override: Option<PathBuf>, vault_id: &str) -> Self {
        match usb_override {
            Some(dir) => Self {
                index,
                share_path: dir.join(format!("cyopg_{}_share{}.json", &vault_id[..8], index)),
                is_external: true,
            },
            None => Self {
                index,
                share_path: default_dir.join("share.json"),
                is_external: false,
            },
        }
    }
}

impl ShareAdapter for UsbAdapter {
    fn index(&self) -> u8 {
        self.index
    }

    fn kind(&self) -> ShareKind {
        ShareKind::Usb
    }

    fn store(&self, share: &ShareRecord, _now: i64) -> Result<()> {
        write_json_pretty(&self.share_path, share)
    }

    fn status(&self, _now: i64) -> ShareStatus {
        let available = self.share_path.exists();
        ShareStatus {
            index: self.index,
            kind: ShareKind::Usb,
            label: ShareKind::Usb.display_name().into(),
            location: self.share_path.display().to_string(),
            mode: if self.is_external {
                "harici-usb".into()
            } else {
                "yerel-sim".into()
            },
            available,
            detail: if available {
                if self.is_external {
                    "Harici USB sürücüde bulundu".into()
                } else {
                    "Mevcut ve okunabilir (simüle USB dizini)".into()
                }
            } else {
                "USB pay dosyası bulunamadı (sürücü takılı değil olabilir)".into()
            },
        }
    }

    fn load(&self, expected_vault_id: &str, _now: i64) -> Result<ShareRecord> {
        let share: ShareRecord = read_json(&self.share_path)?;
        let _ = share.decode_and_verify(expected_vault_id)?;
        Ok(share)
    }
}
