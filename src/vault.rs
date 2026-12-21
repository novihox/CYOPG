//! Üst seviye Kasa (Vault) orkestrasyonu.
//!
//! Akış:
//! `[Düz Dosya] -> (AES-256-GCM / XChaCha20-Poly1305) -> [Şifreli Payload] <- DEK (32 byte)`
//! `DEK -> Shamir Secret Sharing (k-of-n) -> [Device, USB, Cloud, Timelock, Dead-Man Escrow]`

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::payload::{open_payload, parse_payload_header, seal_payload, PayloadHeader};
use crate::crypto::{generate_dek, generate_vault_id, CipherKind, DEK_LEN};
use crate::error::{io_err, CyopgError, Result};
use crate::shamir::share::ShareRecord;
use crate::shamir::{combine_shares, split_secret};
use crate::storage::cloud::CloudAdapter;
use crate::storage::device::DeviceAdapter;
use crate::storage::escrow::{EscrowAdapter, EscrowPolicy};
use crate::storage::timelock::TimelockAdapter;
use crate::storage::usb::UsbAdapter;
use crate::storage::{
    format_timestamp, read_json, share_subdir, write_json_pretty, ShareAdapter, ShareKind,
    ShareStatus,
};

pub const MANIFEST_FILE: &str = "vault.json";
pub const PAYLOAD_FILE: &str = "payload.cyopg";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultManifest {
    pub version: u8,
    pub vault_id: String,
    pub cipher: CipherKind,
    pub threshold: u8,
    pub total_shares: u8,
    pub original_filename: String,
    pub original_size: u64,
    pub payload_file: String,
    pub created_at: i64,
    pub created_at_iso: String,
    pub usb_external_dir: Option<String>,
    pub timelock_secs: i64,
    pub escrow_timeout_secs: i64,
    pub beneficiary: String,
    pub shares: Vec<ShareManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareManifestEntry {
    pub index: u8,
    pub kind: ShareKind,
    pub label: String,
    pub dir: String,
}

#[derive(Debug, Clone)]
pub struct EncryptOptions {
    pub input_file: PathBuf,
    pub vault_dir: PathBuf,
    pub cipher: CipherKind,
    pub threshold: u8,
    pub total_shares: u8,
    pub share_kinds: Option<Vec<ShareKind>>,
    pub usb_dir: Option<PathBuf>,
    pub timelock_secs: i64,
    pub escrow_timeout_secs: i64,
    pub beneficiary: String,
    pub now: i64,
}

#[derive(Debug, Clone)]
pub struct DecryptOptions {
    pub vault_dir: PathBuf,
    pub output_file: PathBuf,
    pub usb_dir: Option<PathBuf>,
    pub explicit_share_files: Vec<PathBuf>,
    pub now: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatusReport {
    pub manifest: VaultManifest,
    pub now: i64,
    pub now_iso: String,
    pub available_count: usize,
    pub recoverable: bool,
    pub shares: Vec<ShareStatus>,
}

#[derive(Debug, Clone)]
pub struct ShareVerifyEntry {
    pub index: u8,
    pub kind: ShareKind,
    pub label: String,
    pub state: ShareVerifyState,
}

#[derive(Debug, Clone)]
pub enum ShareVerifyState {
    Valid,
    Locked(String),
    InvalidOrMissing(String),
}

#[derive(Debug, Clone)]
pub struct VaultVerifyReport {
    pub vault_id: String,
    pub threshold: u8,
    pub total_shares: u8,
    pub payload_header_ok: bool,
    pub payload_error: Option<String>,
    pub valid_count: usize,
    pub shares: Vec<ShareVerifyEntry>,
}

/// Düz dosyayı şifreler, 32-byte DEK'i k-of-n Shamir paylarına böler ve kasaya dağıtır.
pub fn encrypt_file(opts: EncryptOptions) -> Result<VaultManifest> {
    if opts.threshold < 2 {
        return Err(CyopgError::InvalidShamirParam(
            "eşik (k) en az 2 olmalıdır".into(),
        ));
    }
    if opts.threshold > opts.total_shares {
        return Err(CyopgError::InvalidShamirParam(format!(
            "eşik (k={}) toplam pay sayısından (n={}) büyük olamaz",
            opts.threshold, opts.total_shares
        )));
    }
    let share_kinds = match opts.share_kinds.as_ref() {
        Some(kinds) => {
            if kinds.len() != opts.total_shares as usize {
                return Err(CyopgError::InvalidShamirParam(format!(
                    "seçilen pay türü sayısı ({}) toplam pay sayısına (n={}) eşit olmalıdır",
                    kinds.len(),
                    opts.total_shares
                )));
            }
            for (index, kind) in kinds.iter().enumerate() {
                if kinds[..index].contains(kind) {
                    return Err(CyopgError::InvalidShamirParam(format!(
                        "yinelenen pay türü: {}",
                        kind.display_name()
                    )));
                }
            }
            kinds.clone()
        }
        None => (1..=opts.total_shares).map(ShareKind::from_index).collect(),
    };
    let target_was_empty = if opts.vault_dir.exists() {
        let mut entries = fs::read_dir(&opts.vault_dir).map_err(|e| io_err(&opts.vault_dir, e))?;
        if entries
            .next()
            .transpose()
            .map_err(|e| io_err(&opts.vault_dir, e))?
            .is_some()
        {
            return Err(CyopgError::VaultAlreadyExists(opts.vault_dir));
        }
        true
    } else {
        false
    };

    let plaintext =
        Zeroizing::new(fs::read(&opts.input_file).map_err(|e| io_err(&opts.input_file, e))?);
    let original_filename = opts
        .input_file
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "payload.bin".into());
    let vault_id = generate_vault_id();
    let parent_dir = opts
        .vault_dir
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent_dir).map_err(|e| io_err(parent_dir, e))?;
    let staging_dir = parent_dir.join(format!(".cyopg-staging-{vault_id}"));
    fs::create_dir(&staging_dir).map_err(|e| io_err(&staging_dir, e))?;

    let manifest = match encrypt_into_staging(
        &opts,
        &staging_dir,
        share_kinds,
        vault_id,
        &plaintext,
        original_filename,
    ) {
        Ok(manifest) => manifest,
        Err(error) => return Err(cleanup_staging(&staging_dir, error)),
    };

    let commit = (|| {
        if target_was_empty {
            let mut entries =
                fs::read_dir(&opts.vault_dir).map_err(|e| io_err(&opts.vault_dir, e))?;
            if entries
                .next()
                .transpose()
                .map_err(|e| io_err(&opts.vault_dir, e))?
                .is_some()
            {
                return Err(CyopgError::VaultAlreadyExists(opts.vault_dir.clone()));
            }
            fs::remove_dir(&opts.vault_dir).map_err(|e| io_err(&opts.vault_dir, e))?;
        } else if opts.vault_dir.exists() {
            return Err(CyopgError::VaultAlreadyExists(opts.vault_dir.clone()));
        }
        fs::rename(&staging_dir, &opts.vault_dir).map_err(|e| io_err(&opts.vault_dir, e))
    })();
    if let Err(error) = commit {
        return Err(cleanup_staging(&staging_dir, error));
    }

    Ok(manifest)
}

fn encrypt_into_staging(
    opts: &EncryptOptions,
    staging_dir: &Path,
    share_kinds: Vec<ShareKind>,
    vault_id: String,
    plaintext: &[u8],
    original_filename: String,
) -> Result<VaultManifest> {
    let dek = generate_dek();

    let header = PayloadHeader {
        version: 1,
        vault_id: vault_id.clone(),
        cipher: opts.cipher,
        threshold: opts.threshold,
        total_shares: opts.total_shares,
        original_filename: original_filename.clone(),
        original_size: plaintext.len() as u64,
        created_at: opts.now,
    };
    let blob = seal_payload(&header, &dek, plaintext)?;
    let payload_path = staging_dir.join(PAYLOAD_FILE);
    fs::write(&payload_path, &blob).map_err(|e| io_err(&payload_path, e))?;

    let raw_shares = split_secret(&*dek, opts.threshold, opts.total_shares)?;

    let mut share_entries = Vec::with_capacity(raw_shares.len());
    for ((idx, raw_data), kind) in raw_shares.into_iter().zip(share_kinds) {
        let dir_name = kind.dir_name(idx);
        let dir_path = share_subdir(staging_dir, kind, idx);
        let share_record = ShareRecord::new(
            vault_id.clone(),
            idx,
            opts.threshold,
            opts.total_shares,
            kind.display_name(),
            &raw_data,
        );

        let adapter = build_adapter(
            idx,
            kind,
            dir_path,
            opts.usb_dir.clone(),
            &vault_id,
            opts.timelock_secs,
            opts.escrow_timeout_secs,
            &opts.beneficiary,
        );
        adapter.store(&share_record, opts.now)?;

        share_entries.push(ShareManifestEntry {
            index: idx,
            kind,
            label: kind.display_name().into(),
            dir: format!("shares/{dir_name}"),
        });
    }

    let manifest = VaultManifest {
        version: 1,
        vault_id,
        cipher: opts.cipher,
        threshold: opts.threshold,
        total_shares: opts.total_shares,
        original_filename,
        original_size: plaintext.len() as u64,
        payload_file: PAYLOAD_FILE.into(),
        created_at: opts.now,
        created_at_iso: format_timestamp(opts.now),
        usb_external_dir: opts.usb_dir.as_ref().map(|p| p.display().to_string()),
        timelock_secs: opts.timelock_secs,
        escrow_timeout_secs: opts.escrow_timeout_secs,
        beneficiary: opts.beneficiary.clone(),
        shares: share_entries,
    };
    write_json_pretty(&staging_dir.join(MANIFEST_FILE), &manifest)?;
    Ok(manifest)
}

fn cleanup_staging(staging_dir: &Path, error: CyopgError) -> CyopgError {
    match fs::remove_dir_all(staging_dir) {
        Ok(()) => error,
        Err(cleanup_error) if cleanup_error.kind() == std::io::ErrorKind::NotFound => error,
        Err(cleanup_error) => CyopgError::InvalidConfig(format!(
            "{error}; geçici kasa dizini temizlenemedi ({}): {cleanup_error}",
            staging_dir.display()
        )),
    }
}

/// Kasa durumunu ve payların erişilebilirlik özetini döndürür.
pub fn inspect_status(
    vault_dir: &Path,
    usb_override: Option<PathBuf>,
    now: i64,
) -> Result<VaultStatusReport> {
    let manifest = load_manifest(vault_dir)?;
    let adapters = build_adapters_from_manifest(vault_dir, &manifest, usb_override);

    let shares: Vec<ShareStatus> = adapters
        .iter()
        .map(|adapter| {
            let mut status = adapter.status(now);
            if status.available {
                if let Err(error) = adapter.load(&manifest.vault_id, now) {
                    status.available = false;
                    status.detail = format!("Pay bulundu ancak doğrulanamadı: {error}");
                }
            }
            status
        })
        .collect();
    let available_count = shares.iter().filter(|s| s.available).count();
    let recoverable = available_count >= manifest.threshold as usize;

    Ok(VaultStatusReport {
        manifest,
        now,
        now_iso: format_timestamp(now),
        available_count,
        recoverable,
        shares,
    })
}

/// Payload başlığını ve tüm erişilebilir payların SHA-256 doğrulama özetini kontrol eder.
pub fn verify_vault(
    vault_dir: &Path,
    usb_override: Option<PathBuf>,
    now: i64,
) -> Result<VaultVerifyReport> {
    let manifest = load_manifest(vault_dir)?;
    let payload_path = vault_dir.join(&manifest.payload_file);
    let (payload_header_ok, payload_error) = match fs::read(&payload_path) {
        Ok(bytes) => match parse_payload_header(&bytes) {
            Ok(h) if h.vault_id == manifest.vault_id => (true, None),
            Ok(h) => (
                false,
                Some(format!(
                    "vault_id uyuşmuyor (manifest={}, payload={})",
                    manifest.vault_id, h.vault_id
                )),
            ),
            Err(e) => (false, Some(e.to_string())),
        },
        Err(e) => (false, Some(e.to_string())),
    };

    let adapters = build_adapters_from_manifest(vault_dir, &manifest, usb_override);
    let mut share_reports = Vec::with_capacity(adapters.len());
    let mut valid_count = 0usize;

    for adapter in adapters {
        let state = match adapter.load(&manifest.vault_id, now) {
            Ok(_) => {
                valid_count += 1;
                ShareVerifyState::Valid
            }
            Err(CyopgError::ShareLocked { reason, .. }) => ShareVerifyState::Locked(reason),
            Err(e) => ShareVerifyState::InvalidOrMissing(e.to_string()),
        };
        share_reports.push(ShareVerifyEntry {
            index: adapter.index(),
            kind: adapter.kind(),
            label: adapter.kind().display_name().into(),
            state,
        });
    }

    Ok(VaultVerifyReport {
        vault_id: manifest.vault_id,
        threshold: manifest.threshold,
        total_shares: manifest.total_shares,
        payload_header_ok,
        payload_error,
        valid_count,
        shares: share_reports,
    })
}

/// Erişilebilir en az `k` payı toplayıp DEK'i yeniden oluşturur ve dosyayı çözer.
pub fn decrypt_vault(opts: DecryptOptions) -> Result<(PayloadHeader, Vec<u8>)> {
    let manifest = load_manifest(&opts.vault_dir)?;
    let payload_path = opts.vault_dir.join(&manifest.payload_file);
    let blob = fs::read(&payload_path).map_err(|e| io_err(&payload_path, e))?;

    let mut collected: Vec<(u8, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut used_indices: Vec<u8> = Vec::new();
    let mut skipped_notes: Vec<String> = Vec::new();

    if !opts.explicit_share_files.is_empty() {
        for path in &opts.explicit_share_files {
            let record: ShareRecord = read_json(path)?;
            let (idx, raw) = record.decode_and_verify(&manifest.vault_id)?;
            if !used_indices.contains(&idx) {
                used_indices.push(idx);
                collected.push((idx, raw));
            }
        }
    } else {
        let adapters = build_adapters_from_manifest(&opts.vault_dir, &manifest, opts.usb_dir);
        for adapter in adapters {
            if collected.len() >= manifest.threshold as usize {
                break;
            }
            match adapter.load(&manifest.vault_id, opts.now) {
                Ok(record) => match record.decode_and_verify(&manifest.vault_id) {
                    Ok((idx, raw)) => {
                        if !used_indices.contains(&idx) {
                            used_indices.push(idx);
                            collected.push((idx, raw));
                        }
                    }
                    Err(e) => skipped_notes.push(format!("Share #{}: {e}", adapter.index())),
                },
                Err(e) => skipped_notes.push(format!("Share #{}: {e}", adapter.index())),
            }
        }
    }

    if collected.len() < manifest.threshold as usize {
        return Err(CyopgError::InsufficientShares {
            required: manifest.threshold,
            available: collected.len(),
        });
    }

    // Lagrange interpolasyonu ile DEK'i geri oluştur.
    let recovered_vec = combine_shares(&collected, manifest.threshold)?;
    if recovered_vec.len() != DEK_LEN {
        return Err(CyopgError::DecryptionFailed);
    }
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    dek.copy_from_slice(&recovered_vec);

    // Payload'ı çöz ve bütünlüğünü doğrula (AAD dahil).
    let (header, plaintext) = open_payload(&blob, &dek)?;
    if header.vault_id != manifest.vault_id {
        return Err(CyopgError::VaultIdMismatch {
            expected: manifest.vault_id,
            found: header.vault_id,
        });
    }

    if let Some(parent) = opts.output_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
        }
    }
    fs::write(&opts.output_file, &*plaintext).map_err(|e| io_err(&opts.output_file, e))?;
    Ok((header, used_indices))
}

/// Dead-Man Escrow için "hayattayım" (check-in) kaydı oluşturur.
pub fn checkin_escrow(vault_dir: &Path, now: i64) -> Result<EscrowPolicy> {
    let manifest = load_manifest(vault_dir)?;
    let entry = manifest
        .shares
        .iter()
        .find(|s| s.kind == ShareKind::Escrow)
        .ok_or_else(|| CyopgError::InvalidConfig("kasada Dead-Man Escrow payı yok".into()))?;
    let adapter = EscrowAdapter::new(
        entry.index,
        vault_dir.join(&entry.dir),
        manifest.escrow_timeout_secs,
        manifest.beneficiary,
    );
    adapter.checkin(now)
}

/// Süresi dolduysa Timelock (Share 4) kilidini açar.
pub fn unlock_timelock(vault_dir: &Path, now: i64) -> Result<ShareRecord> {
    let manifest = load_manifest(vault_dir)?;
    let entry = manifest
        .shares
        .iter()
        .find(|s| s.kind == ShareKind::Timelock)
        .ok_or_else(|| CyopgError::InvalidConfig("kasada Timelock payı yok".into()))?;
    let adapter = TimelockAdapter::new(
        entry.index,
        vault_dir.join(&entry.dir),
        manifest.timelock_secs,
    );
    adapter.try_unlock(&manifest.vault_id, now)
}

/// Hareketsizlik süresi dolduysa Dead-Man Escrow (Share 5) payını serbest bırakır.
pub fn release_escrow(vault_dir: &Path, now: i64) -> Result<ShareRecord> {
    let manifest = load_manifest(vault_dir)?;
    let entry = manifest
        .shares
        .iter()
        .find(|s| s.kind == ShareKind::Escrow)
        .ok_or_else(|| CyopgError::InvalidConfig("kasada Dead-Man Escrow payı yok".into()))?;
    let adapter = EscrowAdapter::new(
        entry.index,
        vault_dir.join(&entry.dir),
        manifest.escrow_timeout_secs,
        manifest.beneficiary,
    );
    adapter.try_release(&manifest.vault_id, now)
}

pub fn load_manifest(vault_dir: &Path) -> Result<VaultManifest> {
    let manifest: VaultManifest = read_json(&vault_dir.join(MANIFEST_FILE))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_manifest(manifest: &VaultManifest) -> Result<()> {
    let invalid =
        |reason: &str| CyopgError::InvalidConfig(format!("geçersiz kasa manifesti: {reason}"));

    if manifest.version != 1 {
        return Err(invalid("desteklenmeyen sürüm"));
    }
    if manifest.vault_id.len() != 32 || !manifest.vault_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(
            "vault_id 32 karakterlik hexadecimal bir kimlik olmalıdır",
        ));
    }
    if manifest.threshold < 2 || manifest.threshold > manifest.total_shares {
        return Err(invalid("k/n eşik değerleri geçersiz"));
    }
    if manifest.payload_file != PAYLOAD_FILE {
        return Err(invalid("payload dosya yolu beklenen dosyayla uyuşmuyor"));
    }
    if manifest.shares.len() != manifest.total_shares as usize {
        return Err(invalid("pay listesi toplam pay sayısıyla uyuşmuyor"));
    }

    let mut indices = Vec::with_capacity(manifest.shares.len());
    let mut kinds = Vec::new();
    for share in &manifest.shares {
        if share.index == 0 || share.index > manifest.total_shares || indices.contains(&share.index)
        {
            return Err(invalid("pay indeksleri geçersiz veya yinelenmiş"));
        }
        indices.push(share.index);

        if share.kind != ShareKind::Extra && kinds.contains(&share.kind) {
            return Err(invalid("standart pay türü birden fazla kez listelenmiş"));
        }
        if share.kind != ShareKind::Extra {
            kinds.push(share.kind);
        }

        let expected_dir = format!("shares/{}", share.kind.dir_name(share.index));
        if share.dir != expected_dir {
            return Err(invalid("pay dizini kasa içindeki beklenen dizin değil"));
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_adapter(
    index: u8,
    kind: ShareKind,
    dir: PathBuf,
    usb_override: Option<PathBuf>,
    vault_id: &str,
    timelock_secs: i64,
    escrow_timeout_secs: i64,
    beneficiary: &str,
) -> Box<dyn ShareAdapter> {
    match kind {
        ShareKind::Device | ShareKind::Extra => Box::new(DeviceAdapter::new(index, kind, dir)),
        ShareKind::Usb => Box::new(UsbAdapter::new(index, dir, usb_override, vault_id)),
        ShareKind::Cloud => Box::new(CloudAdapter::new(index, dir, vault_id.to_string())),
        ShareKind::Timelock => Box::new(TimelockAdapter::new(index, dir, timelock_secs)),
        ShareKind::Escrow => Box::new(EscrowAdapter::new(
            index,
            dir,
            escrow_timeout_secs,
            beneficiary.to_string(),
        )),
    }
}

fn build_adapters_from_manifest(
    vault_dir: &Path,
    manifest: &VaultManifest,
    usb_override: Option<PathBuf>,
) -> Vec<Box<dyn ShareAdapter>> {
    let effective_usb =
        usb_override.or_else(|| manifest.usb_external_dir.as_ref().map(PathBuf::from));
    manifest
        .shares
        .iter()
        .map(|entry| {
            let dir = vault_dir.join(&entry.dir);
            build_adapter(
                entry.index,
                entry.kind,
                dir,
                if entry.kind == ShareKind::Usb {
                    effective_usb.clone()
                } else {
                    None
                },
                &manifest.vault_id,
                manifest.timelock_secs,
                manifest.escrow_timeout_secs,
                &manifest.beneficiary,
            )
        })
        .collect()
}
