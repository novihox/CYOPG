//! CYOPG doğal Windows masaüstü istemcisi (konsol penceresi olmadan açılır).
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

fn main() -> eframe::Result<()> {
    cyopg::gui::launch_desktop_client()
}
