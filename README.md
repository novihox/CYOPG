# CYOPG
Multi-Layer Encrypted File Vault


# CYOPG — Multi-Layer Encrypted File Vault

A local file vault built in Rust using AES-256-GCM / XChaCha20-Poly1305 and Shamir Secret Sharing (k-of-n).

> **Status: prototype; not yet production-ready.** Encryption and the local recovery flow work. The Cloud, Timelock, and Dead-Man Escrow adapters are local simulations; do not use this release as a sole backup or a real timelock/escrow service. Keep an original copy and an independent backup of important files.

## Running on Windows

### Prebuilt desktop app

From the repository folder in PowerShell:

```powershell
.\cyopg.exe
```

Launching the app without arguments also starts the desktop UI. On the new vault screen, you can pick 2–5 share types from Device, USB, Cloud, Timelock, and Escrow, and set the recovery threshold. The default selection is all five types with 3-of-5.

In the UI, open the **New Vault** page, select the file to encrypt, choose the vault folder, pick your share types and `k` threshold, and click **Encrypt and Create Vault**.

### Building from source

Rust stable and Windows GNU compiler/linker tools (MinGW/WinLibs) must be installed. To avoid linker issues in working directories containing non-ASCII characters, route build output to a temporary folder with an ASCII path:

```powershell
$env:PATH = "$HOME\.cargo\bin;$env:PATH"
$env:CARGO_TARGET_DIR = "$env:TEMP\cyopg-target"
cargo build --release --bin cyopg-client
& "$env:CARGO_TARGET_DIR\release\cyopg-client.exe"
```

This produces `cyopg-client.exe`. The prebuilt `cyopg.exe` in the repository is the desktop client; use the `--bin cyopg` examples below to run CLI commands. Building from source does not automatically embed the Windows ICO resource into the executable.

## Example vault with the CLI

First, view the CLI options:

```powershell
cargo run --bin cyopg -- --help
```

Create a local demo vault using the sample file in the repository. The output directory must not already exist and be non-empty:

```powershell
cargo run --bin cyopg -- encrypt .\ornek_gizli.txt --out .\cyopg-demo-vault -k 3 -n 5 --timelock-secs 60 --escrow-timeout-secs 120 --beneficiary "Demo"
```

Check the vault status and share integrity:

```powershell
cargo run --bin cyopg -- status .\cyopg-demo-vault
cargo run --bin cyopg -- verify .\cyopg-demo-vault
```

Test recovery. Use a different output name so you do not overwrite the original sample file:

```powershell
cargo run --bin cyopg -- decrypt .\cyopg-demo-vault --out .\ornek_gizli.kurtarildi.txt
```

To test the demo timers, wait for the Timelock duration to expire and unlock it:

```powershell
cargo run --bin cyopg -- unlock-timelock .\cyopg-demo-vault
```

Run `checkin` before the Escrow timeout expires to refresh the counter. This restarts the release time:

```powershell
cargo run --bin cyopg -- checkin .\cyopg-demo-vault
```

After waiting for the Escrow timeout to expire without any check-in, release the share:

```powershell
cargo run --bin cyopg -- release-escrow .\cyopg-demo-vault
```

`--at-time` is a clock parameter for testing/simulation; it does not provide a trusted time source.

### Using a real USB folder

In the CLI, you can specify a folder on a mounted external drive with `--usb-dir`:

```powershell
cargo run --bin cyopg -- encrypt .\ornek_gizli.txt --out .\cyopg-usb-demo -k 3 -n 5 --usb-dir "E:\CYOPG" --timelock-secs 60 --escrow-timeout-secs 120
```

Replace `E:\CYOPG` with your actual mounted drive. If `--usb-dir` is omitted, the USB share is also stored in the local simulation folder inside the vault. In the CLI, share types cannot be selected individually like in the GUI; for `-n`, the default order is Device, USB, Cloud, Timelock, Escrow.

## Current architecture and limitations

- Files are encrypted with AES-256-GCM or XChaCha20-Poly1305 using a random 32-byte DEK. The payload header is included in the AEAD AAD.
- The DEK is split with k-of-n Shamir Secret Sharing over GF(256). The minimum threshold is 2.
- The device share is kept in the local vault directory. If an external USB path is given, the USB share is written to the selected drive.
- The cloud adapter is currently a `local-sim` folder and does not connect to any cloud provider.
- Timelock and Escrow are currently local policy/envelope simulations. Because the simulation key lives in the same local envelope structure, these are not cryptographic timelocks or independent escrow services.

## Requirements for production

To label this release production-ready, at a minimum you need:

1. **Real cloud provider:** Choosing a target such as S3/R2/WebDAV and implementing API, authentication, retry, conflict, and deletion flows. Access keys should not be placed in source code or plaintext config files; store them in the OS credential vault.
2. **Real Timelock:** Integrating a cryptographic timelock such as drand tlock—along with network/chain selection and recovery scenarios—instead of a local-clock policy.
3. **Independent Escrow service:** An authenticated, trusted server or multi-approver setup that tracks check-in deadlines even when the app is closed. A desktop client alone cannot reliably enforce a Dead-Man rule.
4. **Device key protection:** A mechanism such as Windows DPAPI / Windows Credential Manager for the device share, plus a documented recovery process for device loss.
5. **Production operations:** A versioned payload format with streaming support, rollback/cleanup on external service errors, backup-and-restore drills, signed distribution, and an update process.

Before these external systems are chosen and implemented, do not treat Cloud, Timelock, or Escrow as real, independent shares. Before using it on real files, run `verify` and perform a successful `decrypt` recovery test to a different location; do not delete the original file.

## Tests

```powershell
cargo test --all-targets
```

The tests cover Shamir combinations, encryption/recovery, share corruption, manifest validation, and half-vault cleanup on storage failures.
