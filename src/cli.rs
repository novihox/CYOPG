//! Komut satırı (CLI) argüman tanımları.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::crypto::CipherKind;

#[derive(Debug, Parser)]
#[command(
    name = "cyopg",
    version,
    about = "AEAD + Shamir Secret Sharing (k-of-n) tabanlı çok katmanlı dosya kasası",
    long_about = "Düz dosyayı AES-256-GCM veya XChaCha20-Poly1305 ile şifreler, 32-byte DEK anahtarını\nShamir Secret Sharing (örn. 3-of-5) ile bölerek Cihaz, USB, Bulut, Timelock ve Dead-Man Escrow\nadaptörlerine dağıtır."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Doğal masaüstü istemci penceresini açar (argümansız çalıştırıldığında da açılır)
    Gui,

    /// Dosyayı şifreler ve 32-byte DEK anahtarını k-of-n paylara bölerek yeni kasa oluşturur
    Encrypt {
        /// Şifrelenecek düz dosya yolu
        input: PathBuf,

        /// Oluşturulacak kasa dizini
        #[arg(short, long)]
        out: PathBuf,

        /// Simetrik AEAD algoritması
        #[arg(long, value_enum, default_value_t = CipherKind::XChaCha20Poly1305)]
        cipher: CipherKind,

        /// Kurtarma için gerekli minimum pay sayısı (k)
        #[arg(short = 'k', long, default_value_t = 3)]
        threshold: u8,

        /// Üretilecek toplam pay sayısı (n)
        #[arg(short = 'n', long, default_value_t = 5)]
        shares: u8,

        /// Harici USB sürücü dizini (belirtilmezse yerel simülasyon kullanılır)
        #[arg(long)]
        usb_dir: Option<PathBuf>,

        /// Share 4 (Timelock) kilit süresi (saniye, varsayılan: 24 saat)
        #[arg(long, default_value_t = 86_400)]
        timelock_secs: i64,

        /// Share 5 (Dead-Man Escrow) hareketsizlik süresi (saniye, varsayılan: 7 gün)
        #[arg(long, default_value_t = 604_800)]
        escrow_timeout_secs: i64,

        /// Share 5 emanet lehtarı (e-posta veya isim)
        #[arg(long, default_value = "belirtilmedi")]
        beneficiary: String,

        /// Simülasyon testi için özel Unix zaman damgası (boş bırakılırsa şimdiki zaman)
        #[arg(long)]
        at_time: Option<i64>,
    },

    /// Kasa özetini ve payların anlık erişilebilirlik durumunu gösterir
    Status {
        /// Kasa dizini
        vault: PathBuf,

        /// Harici USB sürücü dizini (varsa)
        #[arg(long)]
        usb_dir: Option<PathBuf>,

        /// Simülasyon testi için özel Unix zaman damgası
        #[arg(long)]
        at_time: Option<i64>,
    },

    /// Payload başlığını ve erişilebilir payların SHA-256 bütünlüğünü doğrular
    Verify {
        /// Kasa dizini
        vault: PathBuf,

        /// Harici USB sürücü dizini (varsa)
        #[arg(long)]
        usb_dir: Option<PathBuf>,

        /// Simülasyon testi için özel Unix zaman damgası
        #[arg(long)]
        at_time: Option<i64>,
    },

    /// Erişilebilir en az k pay ile DEK'i birleştirip dosyayı çözer
    Decrypt {
        /// Kasa dizini
        vault: PathBuf,

        /// Çözülmüş dosyanın yazılacağı hedef yol
        #[arg(short, long)]
        out: PathBuf,

        /// Harici USB sürücü dizini (varsa)
        #[arg(long)]
        usb_dir: Option<PathBuf>,

        /// Otomatik keşif yerine doğrudan kullanılacak pay JSON dosyaları (birden fazla verilebilir)
        #[arg(long = "share-file")]
        share_files: Vec<PathBuf>,

        /// Simülasyon testi için özel Unix zaman damgası
        #[arg(long)]
        at_time: Option<i64>,
    },

    /// Dead-Man Escrow (Share 5) için "hayattayım" sinyali verip sayacı sıfırlar
    Checkin {
        /// Kasa dizini
        vault: PathBuf,

        /// Simülasyon testi için özel Unix zaman damgası
        #[arg(long)]
        at_time: Option<i64>,
    },

    /// Süresi dolduysa Timelock (Share 4) kilidini açar
    UnlockTimelock {
        /// Kasa dizini
        vault: PathBuf,

        /// Simülasyon testi için özel Unix zaman damgası
        #[arg(long)]
        at_time: Option<i64>,
    },

    /// Hareketsizlik süresi dolduysa Dead-Man Escrow (Share 5) payını serbest bırakır
    ReleaseEscrow {
        /// Kasa dizini
        vault: PathBuf,

        /// Simülasyon testi için özel Unix zaman damgası
        #[arg(long)]
        at_time: Option<i64>,
    },
}
