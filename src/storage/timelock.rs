//! Share 4: Zaman Kilidi (Timelock) adaptörü (yerel simülasyon).
//!
//! Pay, `unlock_at` zaman damgası gelene kadar şifreli zarf (`share.locked.json`)
//! içinde kilitli tutulur. Süre dolduğunda `decrypt` veya `unlock-timelock`
//! komutu payı çözerek açar.
//!
//! NOT: Yerel simülasyon yalnızca politika mantığını ve kasa kurtarma akışını
//! doğrular. Gerçek kriptografik zaman kilidi için ileride **drand tlock** ağı
//! (zaman tabanlı IBE/BLS şifreleme) entegre edilmelidir.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{CyopgError, Result};
use crate::shamir::share::ShareRecord;
use crate::storage::{
    format_duration, format_timestamp, open_sim_envelope, read_json, seal_sim_envelope,
    write_json_pretty, ShareAdapter, ShareKind, ShareStatus, SimLockedEnvelope,
};

const TIMELOCK_AAD: &[u8] = b"CYOPG-TIMELOCK-SIM-V1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelockPolicy {
    pub mode: String,
    pub simulation: bool,
    pub created_at: i64,
    pub unlock_at: i64,
    pub unlock_at_iso: String,
    pub unlocked: bool,
    pub unlocked_at: Option<i64>,
    pub note: String,
}

pub struct TimelockAdapter {
    index: u8,
    locked_path: PathBuf,
    unlocked_path: PathBuf,
    policy_path: PathBuf,
    timelock_secs: i64,
}

impl TimelockAdapter {
    pub fn new(index: u8, dir: PathBuf, timelock_secs: i64) -> Self {
        Self {
            index,
            locked_path: dir.join("share.locked.json"),
            unlocked_path: dir.join("share.json"),
            policy_path: dir.join("policy.json"),
            timelock_secs,
        }
    }

    /// Zaman dolduysa kilitli payı açar ve `share.json` olarak diske çıkarır.
    pub fn try_unlock(&self, expected_vault_id: &str, now: i64) -> Result<ShareRecord> {
        let mut policy: TimelockPolicy = read_json(&self.policy_path)?;
        if policy.unlocked && self.unlocked_path.exists() {
            let share: ShareRecord = read_json(&self.unlocked_path)?;
            let _ = share.decode_and_verify(expected_vault_id)?;
            return Ok(share);
        }

        if now < policy.unlock_at {
            let remaining = policy.unlock_at - now;
            return Err(CyopgError::ShareLocked {
                label: ShareKind::Timelock.display_name().into(),
                reason: format!(
                    "açılma zamanı: {} (kalan: {})",
                    policy.unlock_at_iso,
                    format_duration(remaining)
                ),
            });
        }

        let env: SimLockedEnvelope = read_json(&self.locked_path)?;
        let share = open_sim_envelope(&env, TIMELOCK_AAD, expected_vault_id)?;
        write_json_pretty(&self.unlocked_path, &share)?;

        policy.unlocked = true;
        policy.unlocked_at = Some(now);
        write_json_pretty(&self.policy_path, &policy)?;
        Ok(share)
    }
}

impl ShareAdapter for TimelockAdapter {
    fn index(&self) -> u8 {
        self.index
    }

    fn kind(&self) -> ShareKind {
        ShareKind::Timelock
    }

    fn store(&self, share: &ShareRecord, now: i64) -> Result<()> {
        let env = seal_sim_envelope(share, TIMELOCK_AAD)?;
        write_json_pretty(&self.locked_path, &env)?;

        let unlock_at = now + self.timelock_secs.max(0);
        let policy = TimelockPolicy {
            mode: "local-sim".into(),
            simulation: true,
            created_at: now,
            unlock_at,
            unlock_at_iso: format_timestamp(unlock_at),
            unlocked: false,
            unlocked_at: None,
            note: "Yerel zaman kilidi simülasyonu. Üretimde drand tlock ile değiştirilebilir.".into(),
        };
        write_json_pretty(&self.policy_path, &policy)
    }

    fn status(&self, now: i64) -> ShareStatus {
        let policy: Result<TimelockPolicy> = read_json(&self.policy_path);
        match policy {
            Ok(p) => {
                if p.unlocked && self.unlocked_path.exists() {
                    ShareStatus {
                        index: self.index,
                        kind: ShareKind::Timelock,
                        label: ShareKind::Timelock.display_name().into(),
                        location: self.unlocked_path.display().to_string(),
                        mode: "yerel-sim".into(),
                        available: true,
                        detail: "Kilit açıldı ve okunabilir".into(),
                    }
                } else if now >= p.unlock_at && self.locked_path.exists() {
                    ShareStatus {
                        index: self.index,
                        kind: ShareKind::Timelock,
                        label: ShareKind::Timelock.display_name().into(),
                        location: self.locked_path.display().to_string(),
                        mode: "yerel-sim".into(),
                        available: true,
                        detail: format!("Süre doldu ({}) — kurtarmada otomatik açılabilir", p.unlock_at_iso),
                    }
                } else if self.locked_path.exists() {
                    let remaining = p.unlock_at - now;
                    ShareStatus {
                        index: self.index,
                        kind: ShareKind::Timelock,
                        label: ShareKind::Timelock.display_name().into(),
                        location: self.locked_path.display().to_string(),
                        mode: "yerel-sim".into(),
                        available: false,
                        detail: format!(
                            "Kilitli — açılma: {} (kalan: {})",
                            p.unlock_at_iso,
                            format_duration(remaining)
                        ),
                    }
                } else {
                    ShareStatus {
                        index: self.index,
                        kind: ShareKind::Timelock,
                        label: ShareKind::Timelock.display_name().into(),
                        location: self.locked_path.display().to_string(),
                        mode: "yerel-sim".into(),
                        available: false,
                        detail: "Kilitli pay dosyası bulunamadı".into(),
                    }
                }
            }
            Err(_) => ShareStatus {
                index: self.index,
                kind: ShareKind::Timelock,
                label: ShareKind::Timelock.display_name().into(),
                location: self.policy_path.display().to_string(),
                mode: "yerel-sim".into(),
                available: false,
                detail: "Timelock politika dosyası bulunamadı".into(),
            },
        }
    }

    fn load(&self, expected_vault_id: &str, now: i64) -> Result<ShareRecord> {
        if self.unlocked_path.exists() {
            let share: ShareRecord = read_json(&self.unlocked_path)?;
            let _ = share.decode_and_verify(expected_vault_id)?;
            return Ok(share);
        }
        let policy: TimelockPolicy = read_json(&self.policy_path)?;
        if now < policy.unlock_at {
            return Err(CyopgError::ShareLocked {
                label: ShareKind::Timelock.display_name().into(),
                reason: format!(
                    "açılma zamanı: {} (kalan: {})",
                    policy.unlock_at_iso,
                    format_duration(policy.unlock_at - now)
                ),
            });
        }
        let env: SimLockedEnvelope = read_json(&self.locked_path)?;
        open_sim_envelope(&env, TIMELOCK_AAD, expected_vault_id)
    }
}
