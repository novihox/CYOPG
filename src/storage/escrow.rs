//! Share 5: Dead-Man Escrow adaptörü (yerel simülasyon).
//!
//! Kullanıcı düzenli olarak `checkin` komutuyla canlılık (heartbeat) sinyali verir.
//! `last_checkin_at + timeout_seconds` süresi check-in yapılmadan aşılırsa emanet
//! serbest bırakılabilir (`release-escrow`) veya kurtarmada okunabilir.
//!
//! NOT: Gerçek üretimde bu katman güvenilir bir üçüncü taraf emanet sunucusu,
//! çok imzalı onaylayıcı grubu veya zaman kontrollü akıllı kontratla çalışmalıdır.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{CyopgError, Result};
use crate::shamir::share::ShareRecord;
use crate::storage::{
    format_duration, format_timestamp, open_sim_envelope, read_json, seal_sim_envelope,
    write_json_pretty, ShareAdapter, ShareKind, ShareStatus, SimLockedEnvelope,
};

const ESCROW_AAD: &[u8] = b"CYOPG-ESCROW-SIM-V1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowPolicy {
    pub mode: String,
    pub simulation: bool,
    pub beneficiary: String,
    pub timeout_seconds: i64,
    pub last_checkin_at: i64,
    pub last_checkin_iso: String,
    pub due_at: i64,
    pub due_at_iso: String,
    pub released: bool,
    pub released_at: Option<i64>,
    pub note: String,
}

pub struct EscrowAdapter {
    index: u8,
    escrow_path: PathBuf,
    released_path: PathBuf,
    policy_path: PathBuf,
    timeout_seconds: i64,
    beneficiary: String,
}

impl EscrowAdapter {
    pub fn new(
        index: u8,
        dir: PathBuf,
        timeout_seconds: i64,
        beneficiary: impl Into<String>,
    ) -> Self {
        Self {
            index,
            escrow_path: dir.join("share.escrow.json"),
            released_path: dir.join("share.json"),
            policy_path: dir.join("policy.json"),
            timeout_seconds,
            beneficiary: beneficiary.into(),
        }
    }

    /// Kullanıcının "hayattayım" sinyalini kaydeder ve Dead-Man sayacını sıfırlar.
    pub fn checkin(&self, now: i64) -> Result<EscrowPolicy> {
        let mut policy: EscrowPolicy = read_json(&self.policy_path)?;
        if policy.released {
            return Err(CyopgError::InvalidConfig(
                "emanet zaten serbest bırakıldığı için check-in yapılamaz".into(),
            ));
        }
        policy.last_checkin_at = now;
        policy.last_checkin_iso = format_timestamp(now);
        policy.due_at = now + policy.timeout_seconds.max(0);
        policy.due_at_iso = format_timestamp(policy.due_at);
        write_json_pretty(&self.policy_path, &policy)?;
        Ok(policy)
    }

    /// Hareketsizlik süresi dolduysa emanet payını serbest bırakır.
    pub fn try_release(&self, expected_vault_id: &str, now: i64) -> Result<ShareRecord> {
        let mut policy: EscrowPolicy = read_json(&self.policy_path)?;
        if policy.released && self.released_path.exists() {
            let share: ShareRecord = read_json(&self.released_path)?;
            let _ = share.decode_and_verify(expected_vault_id)?;
            return Ok(share);
        }

        if now < policy.due_at {
            let remaining = policy.due_at - now;
            return Err(CyopgError::ShareLocked {
                label: ShareKind::Escrow.display_name().into(),
                reason: format!(
                    "emanet henüz serbest değil; son tarih: {} (kalan: {})",
                    policy.due_at_iso,
                    format_duration(remaining)
                ),
            });
        }

        let env: SimLockedEnvelope = read_json(&self.escrow_path)?;
        let share = open_sim_envelope(&env, ESCROW_AAD, expected_vault_id)?;
        write_json_pretty(&self.released_path, &share)?;

        policy.released = true;
        policy.released_at = Some(now);
        write_json_pretty(&self.policy_path, &policy)?;
        Ok(share)
    }
}

impl ShareAdapter for EscrowAdapter {
    fn index(&self) -> u8 {
        self.index
    }

    fn kind(&self) -> ShareKind {
        ShareKind::Escrow
    }

    fn store(&self, share: &ShareRecord, now: i64) -> Result<()> {
        let env = seal_sim_envelope(share, ESCROW_AAD)?;
        write_json_pretty(&self.escrow_path, &env)?;

        let due_at = now + self.timeout_seconds.max(0);
        let policy = EscrowPolicy {
            mode: "local-sim".into(),
            simulation: true,
            beneficiary: self.beneficiary.clone(),
            timeout_seconds: self.timeout_seconds.max(0),
            last_checkin_at: now,
            last_checkin_iso: format_timestamp(now),
            due_at,
            due_at_iso: format_timestamp(due_at),
            released: false,
            released_at: None,
            note: "Yerel Dead-Man Escrow simülasyonu. Check-in yapılmazsa süre sonunda serbest kalır.".into(),
        };
        write_json_pretty(&self.policy_path, &policy)
    }

    fn status(&self, now: i64) -> ShareStatus {
        let policy: Result<EscrowPolicy> = read_json(&self.policy_path);
        match policy {
            Ok(p) => {
                if p.released && self.released_path.exists() {
                    ShareStatus {
                        index: self.index,
                        kind: ShareKind::Escrow,
                        label: ShareKind::Escrow.display_name().into(),
                        location: self.released_path.display().to_string(),
                        mode: "yerel-sim".into(),
                        available: true,
                        detail: format!("Serbest bırakıldı (lehtar: {})", p.beneficiary),
                    }
                } else if now >= p.due_at && self.escrow_path.exists() {
                    ShareStatus {
                        index: self.index,
                        kind: ShareKind::Escrow,
                        label: ShareKind::Escrow.display_name().into(),
                        location: self.escrow_path.display().to_string(),
                        mode: "yerel-sim".into(),
                        available: true,
                        detail: format!(
                            "Hareketsizlik süresi doldu ({}) — serbest bırakılabilir (lehtar: {})",
                            p.due_at_iso, p.beneficiary
                        ),
                    }
                } else if self.escrow_path.exists() {
                    let remaining = p.due_at - now;
                    ShareStatus {
                        index: self.index,
                        kind: ShareKind::Escrow,
                        label: ShareKind::Escrow.display_name().into(),
                        location: self.escrow_path.display().to_string(),
                        mode: "yerel-sim".into(),
                        available: false,
                        detail: format!(
                            "Emanette kilitli — son check-in: {}, tetiklenme: {} (kalan: {})",
                            p.last_checkin_iso,
                            p.due_at_iso,
                            format_duration(remaining)
                        ),
                    }
                } else {
                    ShareStatus {
                        index: self.index,
                        kind: ShareKind::Escrow,
                        label: ShareKind::Escrow.display_name().into(),
                        location: self.escrow_path.display().to_string(),
                        mode: "yerel-sim".into(),
                        available: false,
                        detail: "Emanet pay dosyası bulunamadı".into(),
                    }
                }
            }
            Err(_) => ShareStatus {
                index: self.index,
                kind: ShareKind::Escrow,
                label: ShareKind::Escrow.display_name().into(),
                location: self.policy_path.display().to_string(),
                mode: "yerel-sim".into(),
                available: false,
                detail: "Escrow politika dosyası bulunamadı".into(),
            },
        }
    }

    fn load(&self, expected_vault_id: &str, now: i64) -> Result<ShareRecord> {
        if self.released_path.exists() {
            let share: ShareRecord = read_json(&self.released_path)?;
            let _ = share.decode_and_verify(expected_vault_id)?;
            return Ok(share);
        }
        let policy: EscrowPolicy = read_json(&self.policy_path)?;
        if now < policy.due_at {
            return Err(CyopgError::ShareLocked {
                label: ShareKind::Escrow.display_name().into(),
                reason: format!(
                    "emanet henüz serbest değil; son tarih: {} (kalan: {})",
                    policy.due_at_iso,
                    format_duration(policy.due_at - now)
                ),
            });
        }
        let env: SimLockedEnvelope = read_json(&self.escrow_path)?;
        open_sim_envelope(&env, ESCROW_AAD, expected_vault_id)
    }
}
