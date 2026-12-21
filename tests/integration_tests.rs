use std::fs;

use cyopg::crypto::CipherKind;
use cyopg::error::CyopgError;
use cyopg::storage::ShareKind;
use cyopg::vault::{
    checkin_escrow, decrypt_vault, encrypt_file, inspect_status, release_escrow, unlock_timelock,
    verify_vault, DecryptOptions, EncryptOptions, ShareVerifyState,
};
use tempfile::tempdir;

#[test]
fn roundtrip_aes_256_gcm_and_xchacha20_poly1305() {
    for cipher in [CipherKind::Aes256Gcm, CipherKind::XChaCha20Poly1305] {
        let dir = tempdir().unwrap();
        let input = dir.path().join("gizli_belge.txt");
        let vault_dir = dir.path().join("kasa");
        let output = dir.path().join("cozulmus.txt");
        let content =
            "Çok gizli proje anahtarları — Türkçe karakter testi: çğıöşüÇĞİÖŞÜ\n".repeat(128);
        fs::write(&input, content.as_bytes()).unwrap();

        let t0 = 1_760_000_000;
        let manifest = encrypt_file(EncryptOptions {
            input_file: input,
            vault_dir: vault_dir.clone(),
            cipher,
            threshold: 3,
            total_shares: 5,
            share_kinds: None,
            usb_dir: None,
            timelock_secs: 3600,
            escrow_timeout_secs: 86_400,
            beneficiary: "mirasci@example.com".into(),
            now: t0,
        })
        .unwrap();
        assert_eq!(manifest.shares.len(), 5);

        // Timelock ve Escrow kilitliyken bile Cihaz + USB + Bulut (3/5) ile çözülebilmeli.
        let status = inspect_status(&vault_dir, None, t0).unwrap();
        assert_eq!(status.available_count, 3);
        assert!(status.recoverable);

        let (header, used) = decrypt_vault(DecryptOptions {
            vault_dir,
            output_file: output.clone(),
            usb_dir: None,
            explicit_share_files: vec![],
            now: t0,
        })
        .unwrap();
        assert_eq!(header.cipher, cipher);
        assert_eq!(used, vec![1, 2, 3]);
        assert_eq!(fs::read_to_string(&output).unwrap(), content);
    }
}

#[test]
fn roundtrip_with_user_selected_share_types() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("selected.txt");
    let vault_dir = dir.path().join("selected_vault");
    let output = dir.path().join("selected_out.txt");
    fs::write(&input, b"selected share types").unwrap();

    let selected = vec![ShareKind::Device, ShareKind::Cloud, ShareKind::Usb];
    let t0 = 1_760_000_000;
    let manifest = encrypt_file(EncryptOptions {
        input_file: input,
        vault_dir: vault_dir.clone(),
        cipher: CipherKind::XChaCha20Poly1305,
        threshold: 2,
        total_shares: selected.len() as u8,
        share_kinds: Some(selected.clone()),
        usb_dir: None,
        timelock_secs: 0,
        escrow_timeout_secs: 0,
        beneficiary: "test".into(),
        now: t0,
    })
    .unwrap();

    assert_eq!(manifest.total_shares, 3);
    assert_eq!(
        manifest
            .shares
            .iter()
            .map(|share| share.kind)
            .collect::<Vec<_>>(),
        selected
    );

    let (_, used) = decrypt_vault(DecryptOptions {
        vault_dir,
        output_file: output.clone(),
        usb_dir: None,
        explicit_share_files: vec![],
        now: t0,
    })
    .unwrap();
    assert_eq!(used, vec![1, 2]);
    assert_eq!(fs::read(&output).unwrap(), b"selected share types");
}

#[test]
fn failed_share_storage_does_not_leave_a_partial_vault() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("input.bin");
    let vault_dir = dir.path().join("vault");
    let invalid_usb_dir = dir.path().join("not_a_directory");
    fs::write(&input, b"transaction test").unwrap();
    fs::write(&invalid_usb_dir, b"occupied").unwrap();

    let result = encrypt_file(EncryptOptions {
        input_file: input,
        vault_dir: vault_dir.clone(),
        cipher: CipherKind::XChaCha20Poly1305,
        threshold: 2,
        total_shares: 5,
        share_kinds: None,
        usb_dir: Some(invalid_usb_dir),
        timelock_secs: 0,
        escrow_timeout_secs: 0,
        beneficiary: "test".into(),
        now: 1_760_000_000,
    });

    assert!(matches!(result, Err(CyopgError::Io { .. })));
    assert!(!vault_dir.exists());
    assert!(fs::read_dir(dir.path()).unwrap().all(|entry| !entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".cyopg-staging-")));
}

#[test]
fn fails_with_two_shares_then_recovers_via_timelock_after_expiry() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("not.bin");
    let vault_dir = dir.path().join("kasa");
    let output = dir.path().join("cikti.bin");
    let secret_data = vec![0x42u8; 4096];
    fs::write(&input, &secret_data).unwrap();

    let t0 = 1_760_000_000;
    encrypt_file(EncryptOptions {
        input_file: input,
        vault_dir: vault_dir.clone(),
        cipher: CipherKind::XChaCha20Poly1305,
        threshold: 3,
        total_shares: 5,
        share_kinds: None,
        usb_dir: None,
        timelock_secs: 600,
        escrow_timeout_secs: 7200,
        beneficiary: "yedek".into(),
        now: t0,
    })
    .unwrap();

    // Bulut payı silindiğinde sadece Cihaz + USB kalır (2 < 3 -> başarısız olmalı).
    fs::remove_file(vault_dir.join("shares/share3_cloud/share.json")).unwrap();

    let err = decrypt_vault(DecryptOptions {
        vault_dir: vault_dir.clone(),
        output_file: output.clone(),
        usb_dir: None,
        explicit_share_files: vec![],
        now: t0 + 100,
    })
    .unwrap_err();
    assert!(matches!(
        err,
        CyopgError::InsufficientShares {
            required: 3,
            available: 2
        }
    ));

    // Süre dolmadan unlock_timelock reddedilmeli.
    let lock_err = unlock_timelock(&vault_dir, t0 + 599).unwrap_err();
    assert!(matches!(lock_err, CyopgError::ShareLocked { .. }));

    // Timelock süresi dolduğunda Cihaz + USB + Timelock (1, 2, 4) ile kurtarılmalı.
    let unlocked = unlock_timelock(&vault_dir, t0 + 600).unwrap();
    assert_eq!(unlocked.index, 4);

    let (_, used) = decrypt_vault(DecryptOptions {
        vault_dir,
        output_file: output.clone(),
        usb_dir: None,
        explicit_share_files: vec![],
        now: t0 + 600,
    })
    .unwrap();
    assert_eq!(used, vec![1, 2, 4]);
    assert_eq!(fs::read(&output).unwrap(), secret_data);
}

#[test]
fn dead_man_escrow_checkin_delays_release_then_allows_recovery() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("vasiyet.txt");
    let vault_dir = dir.path().join("kasa");
    let output = dir.path().join("vasiyet_cozuldu.txt");
    let usb_dir = dir.path().join("sahte_usb");
    fs::create_dir_all(&usb_dir).unwrap();
    fs::write(&input, b"Mirasciya not").unwrap();

    let t0 = 1_760_000_000;
    encrypt_file(EncryptOptions {
        input_file: input,
        vault_dir: vault_dir.clone(),
        cipher: CipherKind::Aes256Gcm,
        threshold: 3,
        total_shares: 5,
        share_kinds: None,
        usb_dir: Some(usb_dir.clone()),
        timelock_secs: 100_000,
        escrow_timeout_secs: 1_000,
        beneficiary: "aile@example.com".into(),
        now: t0,
    })
    .unwrap();

    // Bulut payını sil -> sadece Cihaz + harici USB açık.
    fs::remove_file(vault_dir.join("shares/share3_cloud/share.json")).unwrap();

    // t0 + 800'de check-in yapınca son tarih t0 + 1800 olur.
    let policy = checkin_escrow(&vault_dir, t0 + 800).unwrap();
    assert_eq!(policy.due_at, t0 + 1_800);

    // Eski süre olan t0 + 1000'de artık serbest bırakılamamalı.
    assert!(matches!(
        release_escrow(&vault_dir, t0 + 1_000),
        Err(CyopgError::ShareLocked { .. })
    ));

    // t0 + 1800'de serbest bırakılıp Cihaz + USB + Escrow (1, 2, 5) ile çözülmeli.
    let released = release_escrow(&vault_dir, t0 + 1_800).unwrap();
    assert_eq!(released.index, 5);

    let (_, used) = decrypt_vault(DecryptOptions {
        vault_dir,
        output_file: output.clone(),
        usb_dir: Some(usb_dir),
        explicit_share_files: vec![],
        now: t0 + 1_800,
    })
    .unwrap();
    assert_eq!(used, vec![1, 2, 5]);
    assert_eq!(fs::read(&output).unwrap(), b"Mirasciya not");
}

#[test]
fn detects_tampered_payload_and_share_checksum() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("veri.txt");
    let vault_dir = dir.path().join("kasa");
    let output = dir.path().join("cikti.txt");
    fs::write(&input, b"butunluk testi").unwrap();

    let t0 = 1_760_000_000;
    encrypt_file(EncryptOptions {
        input_file: input,
        vault_dir: vault_dir.clone(),
        cipher: CipherKind::XChaCha20Poly1305,
        threshold: 3,
        total_shares: 5,
        share_kinds: None,
        usb_dir: None,
        timelock_secs: 0,
        escrow_timeout_secs: 0,
        beneficiary: "test".into(),
        now: t0,
    })
    .unwrap();

    let manifest_path = vault_dir.join("vault.json");
    let original_manifest = fs::read(&manifest_path).unwrap();
    let mut manifest: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
    manifest["shares"][0]["dir"] = serde_json::Value::String("../../outside".into());
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        inspect_status(&vault_dir, None, t0),
        Err(CyopgError::InvalidConfig(_))
    ));

    manifest["shares"][0]["dir"] = serde_json::Value::String("shares/share1_device".into());
    manifest["vault_id"] = serde_json::Value::String("short".into());
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        inspect_status(&vault_dir, None, t0),
        Err(CyopgError::InvalidConfig(_))
    ));
    fs::write(&manifest_path, original_manifest).unwrap();

    // Share 1 checksum'ını boz.
    let s1_path = vault_dir.join("shares/share1_device/share.json");
    let mut s1: serde_json::Value = serde_json::from_slice(&fs::read(&s1_path).unwrap()).unwrap();
    s1["checksum_sha256"] = serde_json::Value::String("0".repeat(64));
    fs::write(&s1_path, serde_json::to_vec_pretty(&s1).unwrap()).unwrap();

    let status = inspect_status(&vault_dir, None, t0).unwrap();
    assert_eq!(status.available_count, 4);
    assert!(!status.shares[0].available);

    let report = verify_vault(&vault_dir, None, t0).unwrap();
    assert!(matches!(
        report.shares[0].state,
        ShareVerifyState::InvalidOrMissing(_)
    ));
    // Share 2, 3, 4, 5 sağlam olduğu için hâlâ kurtarılabilmeli (4 >= 3)!
    let (_, used) = decrypt_vault(DecryptOptions {
        vault_dir: vault_dir.clone(),
        output_file: output.clone(),
        usb_dir: None,
        explicit_share_files: vec![],
        now: t0,
    })
    .unwrap();
    assert_eq!(used, vec![2, 3, 4]);

    // Şimdi payload ciphertext'inin son baytını boz -> AEAD reddetmeli.
    let payload_path = vault_dir.join("payload.cyopg");
    let mut blob = fs::read(&payload_path).unwrap();
    *blob.last_mut().unwrap() ^= 0xFF;
    fs::write(&payload_path, &blob).unwrap();

    let err = decrypt_vault(DecryptOptions {
        vault_dir,
        output_file: output,
        usb_dir: None,
        explicit_share_files: vec![],
        now: t0,
    })
    .unwrap_err();
    assert!(matches!(err, CyopgError::DecryptionFailed));
}
