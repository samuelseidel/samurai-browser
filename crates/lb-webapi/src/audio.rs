//! Minimal pure-Rust `OfflineAudioContext` DSP renderer (Oscillator +
//! DynamicsCompressor + Gain) with deterministic `Sfc32` micro-noise.

use std::f64::consts::PI;

use lb_persona::sfc32::Sfc32;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioRenderParams {
    #[serde(default = "default_length")]
    pub length: usize,
    #[serde(default = "default_sample_rate")]
    pub sample_rate: f64,
    #[serde(default = "default_osc_type")]
    pub osc_type: String,
    #[serde(default = "default_frequency")]
    pub frequency: f64,
    #[serde(default = "default_gain")]
    pub gain: f64,
    #[serde(default)]
    pub use_compressor: bool,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default = "default_knee")]
    pub knee: f64,
    #[serde(default = "default_ratio")]
    pub ratio: f64,
}

fn default_length() -> usize {
    5000
}
fn default_sample_rate() -> f64 {
    44_100.0
}
fn default_osc_type() -> String {
    "triangle".into()
}
fn default_frequency() -> f64 {
    10_000.0
}
fn default_gain() -> f64 {
    1.0
}
fn default_threshold() -> f64 {
    -50.0
}
fn default_knee() -> f64 {
    40.0
}
fn default_ratio() -> f64 {
    12.0
}

/// Render a mono float32 audio buffer deterministically using `persona.seeds.audio`.
pub fn render_offline_audio(params: &AudioRenderParams, mut seed: [u8; 16]) -> Vec<f32> {
    let len = params.length.clamp(1, 262_144);
    let sr = params.sample_rate.clamp(8_000.0, 192_000.0);
    let freq = params.frequency.clamp(1.0, sr * 0.5);
    let gain = params.gain.clamp(0.0, 10.0);

    // Mix buffer length and frequency into the seed so distinct audio graphs
    // still remain reproducible per persona.
    for (i, b) in (len as u32).to_be_bytes().into_iter().enumerate() {
        seed[i] ^= b;
    }
    let mut rng = Sfc32::new(seed);
    let mut out = Vec::with_capacity(len);
    let mut env = 0.0f64;

    for i in 0..len {
        let t = i as f64 / sr;
        let phase = (t * freq) % 1.0;
        let raw = match params.osc_type.as_str() {
            "sine" => (2.0 * PI * phase).sin(),
            "square" => {
                if phase < 0.5 {
                    1.0
                } else {
                    -1.0
                }
            }
            "sawtooth" => 2.0 * phase - 1.0,
            _ => {
                // "triangle"
                if phase < 0.25 {
                    4.0 * phase
                } else if phase < 0.75 {
                    2.0 - 4.0 * phase
                } else {
                    4.0 * phase - 4.0
                }
            }
        };

        let mut sample = raw * gain;
        if params.use_compressor {
            // Simple soft-knee envelope follower + gain reduction curve.
            let abs_s = sample.abs();
            env = 0.99 * env + 0.01 * abs_s;
            let db = 20.0 * env.max(1e-9).log10();
            let over = db - params.threshold;
            let reduction_db = if over <= -params.knee * 0.5 {
                0.0
            } else if over < params.knee * 0.5 && params.knee > 0.0 {
                let x = over + params.knee * 0.5;
                (1.0 / params.ratio.max(1.0) - 1.0) * (x * x) / (2.0 * params.knee)
            } else {
                (1.0 / params.ratio.max(1.0) - 1.0) * over
            };
            sample *= 10.0_f64.powf(reduction_db / 20.0);
        }

        // Tiny deterministic per-persona perturbation (1e-7 scale).
        sample += rng.noise_f64(1e-7);
        out.push(sample as f32);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_audio_is_deterministic_per_seed_and_distinct_across_seeds() {
        let params = AudioRenderParams {
            length: 5000,
            sample_rate: 44_100.0,
            osc_type: "triangle".into(),
            frequency: 10_000.0,
            gain: 1.0,
            use_compressor: true,
            threshold: -50.0,
            knee: 40.0,
            ratio: 12.0,
        };
        let a1 = render_offline_audio(&params, [1u8; 16]);
        let a2 = render_offline_audio(&params, [1u8; 16]);
        let b = render_offline_audio(&params, [2u8; 16]);
        assert_eq!(a1.len(), 5000);
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
    }
}
