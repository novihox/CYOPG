use eframe::egui::{self, Color32, Pos2, Rect, Rounding, Sense, Stroke, Vec2};

use crate::storage::ShareKind;

const LOGO_JPEG: &[u8] = include_bytes!("assets/cyopg.jpeg");

pub(super) fn load_logo_icon() -> egui::IconData {
    let rgba = image::load_from_memory(LOGO_JPEG)
        .expect("The embedded CYOPG logo must be a valid JPEG")
        .into_rgba8();
    let (width, height) = rgba.dimensions();
    egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    }
}

pub(super) fn load_logo_texture(ctx: &egui::Context) -> egui::TextureHandle {
    let rgba = image::load_from_memory(LOGO_JPEG)
        .expect("The embedded CYOPG logo must be a valid JPEG")
        .into_rgba8();
    let (width, height) = rgba.dimensions();
    let image =
        egui::ColorImage::from_rgba_unmultiplied([width as usize, height as usize], rgba.as_raw());
    ctx.load_texture("cyopg-logo", image, egui::TextureOptions::LINEAR)
}

pub(super) fn draw_logo(ui: &mut egui::Ui, texture: &egui::TextureHandle, size: f32) {
    ui.add(
        egui::Image::new((texture.id(), Vec2::splat(size))).fit_to_exact_size(Vec2::splat(size)),
    );
}

pub(super) fn draw_share_icon(ui: &mut egui::Ui, kind: ShareKind, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let s = size * 0.36;
    let st = Stroke::new(1.7_f32, color);
    match kind {
        ShareKind::Device | ShareKind::Extra => {
            let r = Rect::from_center_size(c, Vec2::new(s * 1.35, s * 1.9));
            p.rect_stroke(r, Rounding::same(2.5), st);
            p.circle_filled(Pos2::new(c.x, r.bottom() - 3.0), 1.2, color);
        }
        ShareKind::Usb => {
            p.line_segment([Pos2::new(c.x, c.y - s), Pos2::new(c.x, c.y + s * 0.6)], st);
            p.circle_stroke(Pos2::new(c.x, c.y + s * 0.78), s * 0.28, st);
            p.line_segment(
                [
                    Pos2::new(c.x - s * 0.45, c.y - s * 0.45),
                    Pos2::new(c.x, c.y - s),
                ],
                st,
            );
            p.line_segment(
                [
                    Pos2::new(c.x + s * 0.45, c.y - s * 0.45),
                    Pos2::new(c.x, c.y - s),
                ],
                st,
            );
        }
        ShareKind::Cloud => {
            p.circle_stroke(Pos2::new(c.x - s * 0.42, c.y + s * 0.2), s * 0.42, st);
            p.circle_stroke(Pos2::new(c.x + s * 0.1, c.y - s * 0.15), s * 0.52, st);
            p.circle_stroke(Pos2::new(c.x + s * 0.55, c.y + s * 0.25), s * 0.35, st);
        }
        ShareKind::Timelock => {
            p.circle_stroke(c, s * 0.92, st);
            p.line_segment([c, Pos2::new(c.x, c.y - s * 0.55)], st);
            p.line_segment([c, Pos2::new(c.x + s * 0.48, c.y + s * 0.18)], st);
        }
        ShareKind::Escrow => {
            let pts = vec![
                Pos2::new(c.x, c.y - s),
                Pos2::new(c.x + s * 0.85, c.y - s * 0.6),
                Pos2::new(c.x + s * 0.72, c.y + s * 0.3),
                Pos2::new(c.x, c.y + s),
                Pos2::new(c.x - s * 0.72, c.y + s * 0.3),
                Pos2::new(c.x - s * 0.85, c.y - s * 0.6),
            ];
            p.add(egui::Shape::closed_line(pts, st));
            p.circle_filled(c, s * 0.22, color);
        }
    }
}
