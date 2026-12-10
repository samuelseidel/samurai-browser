//! Deterministic persona-driven WebGL / WebGL2 stub readback helper (ADR 0004).

use lb_persona::sfc32::Sfc32;

/// Generate deterministic RGBA8888 pixels for `WebGLRenderingContext.readPixels`
/// seeded from `persona.seeds.webgl` and the active clear color + dimensions.
pub fn seeded_read_pixels(
    width: u32,
    height: u32,
    clear_rgba: [f32; 4],
    draw_count: u32,
    mut seed: [u8; 16],
) -> Vec<u8> {
    let w = width.clamp(1, 1024);
    let h = height.clamp(1, 1024);
    for (i, b) in w.to_be_bytes().into_iter().enumerate() {
        seed[i] ^= b;
    }
    for (i, b) in h.to_be_bytes().into_iter().enumerate() {
        seed[i + 4] ^= b;
    }
    for (i, b) in draw_count.to_be_bytes().into_iter().enumerate() {
        seed[i + 8] ^= b;
    }

    let base_r = (clear_rgba[0].clamp(0.0, 1.0) * 255.0).round() as i32;
    let base_g = (clear_rgba[1].clamp(0.0, 1.0) * 255.0).round() as i32;
    let base_b = (clear_rgba[2].clamp(0.0, 1.0) * 255.0).round() as i32;
    let base_a = (clear_rgba[3].clamp(0.0, 1.0) * 255.0).round() as i32;

    let mut rng = Sfc32::new(seed);
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            if draw_count > 0 {
                let grad = (((x + y) % 64) as i32) * 3;
                out.push(((base_r + grad + rng.noise(2)).clamp(0, 255)) as u8);
                out.push(((base_g + (grad / 2) + rng.noise(2)).clamp(0, 255)) as u8);
                out.push(((base_b + (255 - grad) + rng.noise(2)).clamp(0, 255)) as u8);
                out.push(base_a.max(255) as u8);
            } else {
                out.push(base_r.clamp(0, 255) as u8);
                out.push(base_g.clamp(0, 255) as u8);
                out.push(base_b.clamp(0, 255) as u8);
                out.push(base_a.clamp(0, 255) as u8);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webgl_read_pixels_is_deterministic_per_seed() {
        let a1 = seeded_read_pixels(16, 16, [0.2, 0.4, 0.6, 1.0], 1, [3u8; 16]);
        let a2 = seeded_read_pixels(16, 16, [0.2, 0.4, 0.6, 1.0], 1, [3u8; 16]);
        let b = seeded_read_pixels(16, 16, [0.2, 0.4, 0.6, 1.0], 1, [4u8; 16]);
        assert_eq!(a1.len(), 16 * 16 * 4);
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
    }
}
