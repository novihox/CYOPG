//! Share 3: Bulut (Cloud) adaptörü (yerel simülasyon).
//!
//! Bu sürümde bulut depolama `shares/share3_cloud/` altında simüle edilir ve
//! sağlayıcı üstverisi `metadata.json` içinde tutulur.
//! Sonraki aşamada aynı `ShareAdapter` arayüzüyle S3 / Cloudflare R2 / WebDAV /
//! Google Drive bağlayıcıları takılabilir.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::shamir::share::ShareRecord;
use crate::storage::{
    format_timestamp, read_json, write_json_pretty, ShareAdapter, ShareKind, ShareStatus,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudMetadata {
    pub provider: String,
    pub simulation: bool,
    pub remote_key: String,
    pub uploaded_at: i64,
    pub uploaded_at_iso: String,
    pub note: String,
}

pub struct CloudAdapter {
    index: u8,
    share_path: PathBuf,
    meta_path: PathBuf,
    vault_id: String,
}

impl CloudAdapter {
    pub fn new(index: u8, dir: PathBuf, vault_id: String) -> Self {
        Self {
            index,
            share_path: dir.join("share.json"),
            meta_path: dir.join("metadata.json"),
            vault_id,
        }
    }
}

impl ShareAdapter for CloudAdapter {
    fn index(&self) -> u8 {
        self.index
    }

    fn kind(&self) -> ShareKind {
        ShareKind::Cloud
    }

    fn store(&self, share: &ShareRecord, now: i64) -> Result<()> {
        write_json_pretty(&self.share_path, share)?;
        let meta = CloudMetadata {
            provider: "local-sim".into(),
            simulation: true,
            remote_key: format!("vaults/{}/share_{}.json", self.vault_id, self.index),
            uploaded_at: now,
            uploaded_at_iso: format_timestamp(now),
            note: "Bulut simülasyonu. Üretimde S3 / R2 / WebDAV / Drive adaptörü ile değiştirilebilir.".into(),
        };
        write_json_pretty(&self.meta_path, &meta)
    }

    fn status(&self, _now: i64) -> ShareStatus {
        let available = self.share_path.exists();
        ShareStatus {
            index: self.index,
            kind: ShareKind::Cloud,
            label: ShareKind::Cloud.display_name().into(),
            location: self.share_path.display().to_string(),
            mode: "yerel-sim".into(),
            available,
            detail: if available {
                "Bulut simülasyonunda erişilebilir (provider=local-sim)".into()
            } else {
                "Bulut payı bulunamadı / erişilemiyor".into()
            },
        }
    }

    fn load(&self, expected_vault_id: &str, _now: i64) -> Result<ShareRecord> {
        let share: ShareRecord = read_json(&self.share_path)?;
        let _ = share.decode_and_verify(expected_vault_id)?;
        Ok(share)
    }
}
