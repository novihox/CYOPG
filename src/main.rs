//! CYOPG CLI giriş noktası.

use std::process::ExitCode;

use chrono::Utc;
use clap::Parser;
use cyopg::cli::{Cli, Commands};
use cyopg::error::CyopgError;
use cyopg::gui::launch_desktop_client;
use cyopg::vault::{
    checkin_escrow, decrypt_vault, encrypt_file, inspect_status, release_escrow, unlock_timelock,
    verify_vault, DecryptOptions, EncryptOptions, ShareVerifyState,
};

fn current_time(override_ts: Option<i64>) -> i64 {
    override_ts.unwrap_or_else(|| Utc::now().timestamp())
}

fn run() -> cyopg::error::Result<()> {
    let cli = Cli::parse();

    let command = match cli.command {
        Some(cmd) => cmd,
        None => {
            return launch_desktop_client()
                .map_err(|e| CyopgError::InvalidConfig(format!("masaüstü istemci hatası: {e}")));
        }
    };

    match command {
        Commands::Gui => {
            launch_desktop_client()
                .map_err(|e| CyopgError::InvalidConfig(format!("masaüstü istemci hatası: {e}")))?;
        }

        Commands::Encrypt {
            input,
            out,
            cipher,
            threshold,
            shares,
            usb_dir,
            timelock_secs,
            escrow_timeout_secs,
            beneficiary,
            at_time,
        } => {
            let now = current_time(at_time);
            let manifest = encrypt_file(EncryptOptions {
                input_file: input,
                vault_dir: out.clone(),
                cipher,
                threshold,
                total_shares: shares,
                share_kinds: None,
                usb_dir,
                timelock_secs,
                escrow_timeout_secs,
                beneficiary,
                now,
            })?;

            println!("Kasa başarıyla oluşturuldu!");
            println!("  Kasa dizini   : {}", out.display());
            println!("  Kasa kimliği  : {}", manifest.vault_id);
            println!("  Algoritma     : {}", manifest.cipher.display_name());
            println!(
                "  Eşik düzeni   : {}-of-{} (Shamir Secret Sharing)",
                manifest.threshold, manifest.total_shares
            );
            println!(
                "  Özgün dosya   : {} ({} byte)",
                manifest.original_filename, manifest.original_size
            );
            println!("  Pay dağılımı  :");
            for s in &manifest.shares {
                println!("    [Share #{}] {} -> {}", s.index, s.label, s.dir);
            }
            println!();
            println!(
                "Not: Share 3 (Bulut), Share 4 (Timelock) ve Share 5 (Dead-Man Escrow) bu sürümde yerel simülasyon olarak çalışır."
            );
        }

        Commands::Status {
            vault,
            usb_dir,
            at_time,
        } => {
            let now = current_time(at_time);
            let report = inspect_status(&vault, usb_dir, now)?;
            println!("=== CYOPG Kasa Durumu ===");
            println!("  Kasa kimliği  : {}", report.manifest.vault_id);
            println!("  Algoritma     : {}", report.manifest.cipher.display_name());
            println!("  Özgün dosya   : {}", report.manifest.original_filename);
            println!(
                "  Eşik          : {}-of-{}",
                report.manifest.threshold, report.manifest.total_shares
            );
            println!("  Zaman (UTC)   : {} ({})", report.now_iso, report.now);
            println!(
                "  Kurtarılabilir: {} ({}/{} pay erişilebilir)",
                if report.recoverable { "EVET" } else { "HAYIR" },
                report.available_count,
                report.manifest.total_shares
            );
            println!();
            for s in &report.shares {
                let badge = if s.available { "AÇIK" } else { "KİLİTLİ/YOK" };
                println!(
                    "  [Share #{}: {}] [{}] ({})",
                    s.index, s.label, badge, s.mode
                );
                println!("    Konum : {}", s.location);
                println!("    Durum : {}", s.detail);
            }
        }

        Commands::Verify {
            vault,
            usb_dir,
            at_time,
        } => {
            let now = current_time(at_time);
            let report = verify_vault(&vault, usb_dir, now)?;
            println!("=== CYOPG Bütünlük Doğrulaması ===");
            println!("  Kasa kimliği  : {}", report.vault_id);
            if report.payload_header_ok {
                println!("  Payload başlık: GEÇERLİ");
            } else {
                println!(
                    "  Payload başlık: HATALI ({})",
                    report.payload_error.as_deref().unwrap_or("bilinmiyor")
                );
            }
            println!(
                "  Geçerli pay   : {} / {} (gerekli eşik: {})",
                report.valid_count, report.total_shares, report.threshold
            );
            for s in &report.shares {
                match &s.state {
                    ShareVerifyState::Valid => {
                        println!("  [Share #{}] {} -> GEÇERLİ (SHA-256 tamam)", s.index, s.label);
                    }
                    ShareVerifyState::Locked(reason) => {
                        println!("  [Share #{}] {} -> KİLİTLİ ({reason})", s.index, s.label);
                    }
                    ShareVerifyState::InvalidOrMissing(reason) => {
                        println!("  [Share #{}] {} -> HATALI/EKSİK ({reason})", s.index, s.label);
                    }
                }
            }
        }

        Commands::Decrypt {
            vault,
            out,
            usb_dir,
            share_files,
            at_time,
        } => {
            let now = current_time(at_time);
            let (header, used_indices) = decrypt_vault(DecryptOptions {
                vault_dir: vault,
                output_file: out.clone(),
                usb_dir,
                explicit_share_files: share_files,
                now,
            })?;
            println!("Dosya başarıyla çözüldü ve doğrulandı!");
            println!("  Hedef dosya   : {}", out.display());
            println!("  Özgün ad      : {}", header.original_filename);
            println!("  Boyut         : {} byte", header.original_size);
            println!("  Algoritma     : {}", header.cipher.display_name());
            println!("  Kullanılan    : Share {:?}", used_indices);
        }

        Commands::Checkin { vault, at_time } => {
            let now = current_time(at_time);
            let policy = checkin_escrow(&vault, now)?;
            println!("Dead-Man Escrow check-in kaydedildi!");
            println!("  Son check-in  : {}", policy.last_checkin_iso);
            println!("  Yeni son tarih: {}", policy.due_at_iso);
            println!("  Lehtar        : {}", policy.beneficiary);
        }

        Commands::UnlockTimelock { vault, at_time } => {
            let now = current_time(at_time);
            let share = unlock_timelock(&vault, now)?;
            println!(
                "Timelock kilidi açıldı! (Share #{}: {})",
                share.index, share.label
            );
        }

        Commands::ReleaseEscrow { vault, at_time } => {
            let now = current_time(at_time);
            let share = release_escrow(&vault, now)?;
            println!(
                "Dead-Man Escrow payı serbest bırakıldı! (Share #{}: {})",
                share.index, share.label
            );
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Hata: {err}");
            ExitCode::FAILURE
        }
    }
}
