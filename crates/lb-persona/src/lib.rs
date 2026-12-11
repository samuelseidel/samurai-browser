//! Persona model shared by every layer: browser family, Persona v2 JSON schema,
//! consistency rules, and deterministic SFC32 fingerprint noise.

pub mod sfc32;
pub mod validate;

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
pub use validate::ConsistencyError;

/// Display & viewport geometry reported by `window.screen`, `window.inner*`,
/// `devicePixelRatio`, and CSS media queries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScreenConfig {
    pub width: u32,
    pub height: u32,
    pub avail_width: u32,
    pub avail_height: u32,
    pub inner_width: u32,
    pub inner_height: u32,
    pub color_depth: u8,
    pub device_pixel_ratio: f64,
}

impl Default for ScreenConfig {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            avail_width: 1920,
            avail_height: 1040,
            inner_width: 1920,
            inner_height: 1040,
            color_depth: 24,
            device_pixel_ratio: 1.0,
        }
    }
}

/// Hardware & WebGL capability profile reported by `navigator.*` and
/// `WebGLRenderingContext` / `WebGL2RenderingContext`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareConfig {
    pub platform: String,
    pub concurrency: u32,
    pub device_memory: u32,
    pub max_touch_points: u32,
    pub gpu_vendor: String,
    pub gpu_renderer: String,
    pub webgl_max_texture_size: u32,
    pub webgl_max_viewport_dims: [u32; 2],
    pub webgl_extensions: Vec<String>,
}

impl HardwareConfig {
    pub fn default_win10_chrome() -> Self {
        Self {
            platform: "Win32".into(),
            concurrency: 8,
            device_memory: 8,
            max_touch_points: 0,
            gpu_vendor: "Google Inc. (NVIDIA)".into(),
            gpu_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
                .into(),
            webgl_max_texture_size: 16384,
            webgl_max_viewport_dims: [32767, 32767],
            webgl_extensions: default_chrome_webgl_extensions(),
        }
    }

    pub fn default_win10_firefox() -> Self {
        Self {
            platform: "Win32".into(),
            concurrency: 8,
            device_memory: 8,
            max_touch_points: 0,
            gpu_vendor: "Mozilla".into(),
            gpu_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)".into(),
            webgl_max_texture_size: 16384,
            webgl_max_viewport_dims: [32767, 32767],
            webgl_extensions: default_firefox_webgl_extensions(),
        }
    }
}

fn default_chrome_webgl_extensions() -> Vec<String> {
    [
        "ANGLE_instanced_arrays",
        "EXT_blend_minmax",
        "EXT_color_buffer_half_float",
        "EXT_float_blend",
        "EXT_frag_depth",
        "EXT_shader_texture_lod",
        "EXT_texture_compression_bptc",
        "EXT_texture_compression_rgtc",
        "EXT_texture_filter_anisotropic",
        "OES_element_index_uint",
        "OES_fbo_render_mipmap",
        "OES_standard_derivatives",
        "OES_texture_float",
        "OES_texture_float_linear",
        "OES_texture_half_float",
        "OES_texture_half_float_linear",
        "OES_vertex_array_object",
        "WEBGL_color_buffer_float",
        "WEBGL_compressed_texture_s3tc",
        "WEBGL_compressed_texture_s3tc_srgb",
        "WEBGL_debug_renderer_info",
        "WEBGL_debug_shaders",
        "WEBGL_depth_texture",
        "WEBGL_draw_buffers",
        "WEBGL_lose_context",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn default_firefox_webgl_extensions() -> Vec<String> {
    [
        "ANGLE_instanced_arrays",
        "EXT_blend_minmax",
        "EXT_color_buffer_half_float",
        "EXT_float_blend",
        "EXT_frag_depth",
        "EXT_shader_texture_lod",
        "EXT_texture_filter_anisotropic",
        "OES_element_index_uint",
        "OES_standard_derivatives",
        "OES_texture_float",
        "OES_texture_float_linear",
        "OES_texture_half_float",
        "OES_texture_half_float_linear",
        "OES_vertex_array_object",
        "WEBGL_color_buffer_float",
        "WEBGL_compressed_texture_s3tc",
        "WEBGL_debug_renderer_info",
        "WEBGL_depth_texture",
        "WEBGL_draw_buffers",
        "WEBGL_lose_context",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Locale & timezone profile reported by `navigator.language(s)` and `Intl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleConfig {
    pub language: String,
    pub languages: Vec<String>,
    /// IANA timezone identifier (e.g. `America/New_York`, `Europe/Prague`, `UTC`).
    pub timezone: String,
    /// Fixed UTC offset in minutes (same sign convention as `Date.prototype.getTimezoneOffset`,
    /// e.g. `0` for UTC, `300` for UTC-5, `-60` for UTC+1).
    pub timezone_offset_minutes: i32,
}

impl Default for LocaleConfig {
    fn default() -> Self {
        Self {
            language: "en-US".into(),
            languages: vec!["en-US".into(), "en".into()],
            timezone: "America/New_York".into(),
            timezone_offset_minutes: 300,
        }
    }
}

/// Deterministic 16-byte seeds driving `Sfc32` for reproducible per-persona
/// Canvas 2D, WebGL, and OfflineAudioContext outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaSeeds {
    pub canvas: [u8; 16],
    pub webgl: [u8; 16],
    pub audio: [u8; 16],
}

impl Default for PersonaSeeds {
    fn default() -> Self {
        Self {
            canvas: [
                0x53, 0x61, 0x6d, 0x75, 0x72, 0x61, 0x69, 0x43, 0x61, 0x6e, 0x76, 0x61, 0x73, 0x30,
                0x31, 0x21,
            ],
            webgl: [
                0x53, 0x61, 0x6d, 0x75, 0x72, 0x61, 0x69, 0x57, 0x65, 0x62, 0x47, 0x4c, 0x30, 0x32,
                0x21, 0x21,
            ],
            audio: [
                0x53, 0x61, 0x6d, 0x75, 0x72, 0x61, 0x69, 0x41, 0x75, 0x64, 0x69, 0x6f, 0x30, 0x33,
                0x21, 0x21,
            ],
        }
    }
}

fn default_win10_fonts() -> Vec<String> {
    [
        "Arial",
        "Calibri",
        "Cambria",
        "Consolas",
        "Courier New",
        "Georgia",
        "Segoe UI",
        "Tahoma",
        "Times New Roman",
        "Trebuchet MS",
        "Verdana",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// The complete persona a browsing context presents across TCP, TLS, HTTP/2,
/// JavaScript, Canvas 2D, WebGL, Web Audio, layout/fonts, and `Intl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Persona {
    #[serde(default = "default_firefox_family")]
    pub family: BrowserFamily,
    /// Full `User-Agent` string.
    pub user_agent: String,
    /// `Accept-Language` value, e.g. `en-US,en;q=0.9`.
    pub accept_language: String,
    /// Chrome only: `sec-ch-ua` value, e.g. `"Chromium";v="153", ...`.
    #[serde(default)]
    pub sec_ch_ua: Option<String>,
    /// Chrome only: `sec-ch-ua-platform` value without quotes, e.g. `Windows`.
    #[serde(default)]
    pub sec_ch_ua_platform: Option<String>,
    /// Chrome only: `sec-ch-ua-mobile` (`?0` / `?1`).
    #[serde(default)]
    pub sec_ch_ua_mobile: Option<String>,
    /// `profile_id` of the TLS/H2 profile in `profiles/tls/`.
    pub tls_profile_id: String,
    /// `profile_id` of the TCP/IP SYN profile in `profiles/tcp/`. Its OS must
    /// match the platform in `user_agent` (see [`Persona::ua_os`]).
    #[serde(default = "default_tcp_profile")]
    pub tcp_profile_id: String,
    /// Screen & viewport geometry (M4).
    #[serde(default)]
    pub screen: ScreenConfig,
    /// Hardware & WebGL profile (M4).
    #[serde(default = "HardwareConfig::default_win10_chrome")]
    pub hardware: HardwareConfig,
    /// Locale & timezone profile (M4).
    #[serde(default)]
    pub locale: LocaleConfig,
    /// Deterministic SFC32 seeds for Canvas / WebGL / Audio (M4).
    #[serde(default)]
    pub seeds: PersonaSeeds,
    /// Installed font families exposed to CSS & text measurement (M4).
    #[serde(default = "default_win10_fonts")]
    pub fonts: Vec<String>,
}

fn default_firefox_family() -> BrowserFamily {
    // Persona v1 files omit `family` and load as Firefox (ADR 0006).
    BrowserFamily::Firefox
}

fn default_tcp_profile() -> String {
    "windows_65535".into()
}

impl Persona {
    /// Built-in Chrome 153 on Windows 10 persona, used when none is given.
    pub fn default_chrome() -> Self {
        Self {
            family: BrowserFamily::Chrome,
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
(KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36"
                .into(),
            accept_language: "en-US,en;q=0.9".into(),
            sec_ch_ua: Some(
                r#""Google Chrome";v="153", "Not_A Brand";v="8", "Chromium";v="153""#.into(),
            ),
            sec_ch_ua_platform: Some("Windows".into()),
            sec_ch_ua_mobile: Some("?0".into()),
            tls_profile_id: "chrome_153_linux".into(),
            tcp_profile_id: "windows_65535".into(),
            screen: ScreenConfig::default(),
            hardware: HardwareConfig::default_win10_chrome(),
            locale: LocaleConfig::default(),
            seeds: PersonaSeeds::default(),
            fonts: default_win10_fonts(),
        }
    }

    /// Built-in Firefox 128 on Windows 10 persona (matches the captured
    /// `firefox_128_win10` TLS profile).
    pub fn default_firefox() -> Self {
        Self {
            family: BrowserFamily::Firefox,
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 \
Firefox/128.0"
                .into(),
            accept_language: "en-US,en;q=0.5".into(),
            sec_ch_ua: None,
            sec_ch_ua_platform: None,
            sec_ch_ua_mobile: None,
            tls_profile_id: "firefox_128_win10".into(),
            tcp_profile_id: "windows_65535".into(),
            screen: ScreenConfig::default(),
            hardware: HardwareConfig::default_win10_firefox(),
            locale: LocaleConfig::default(),
            seeds: PersonaSeeds::default(),
            fonts: default_win10_fonts(),
        }
    }

    /// Parse a Persona v2 (or v1) JSON string and run consistency validation.
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let persona: Self =
            serde_json::from_str(raw).map_err(|e| format!("invalid persona JSON: {e}"))?;
        persona.validate().map_err(|errs| {
            let joined = errs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            format!("inconsistent persona: {joined}")
        })?;
        Ok(persona)
    }

    /// Load and validate a Persona JSON file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("reading persona {}: {e}", path.display()))?;
        Self::from_json_str(&raw)
    }

    /// Validate all consistency rules (R01–R10).
    pub fn validate(&self) -> Result<(), Vec<ConsistencyError>> {
        validate::validate(self)
    }

    /// Return a cloned persona adapted to `locale` (e.g. `"de-AT"`, `"cs-CZ"`,
    /// `"fr-FR"`, `"es"`, `"it"`, `"da-DK"`) with matching `Accept-Language`,
    /// `navigator.languages`, and IANA timezone so HTTP headers and JS `Intl`
    /// never contradict each other.
    pub fn with_locale(&self, locale: &str) -> Self {
        let norm = locale.trim().replace('_', "-").to_ascii_lowercase();
        let (lang, base, tz, offset_min): (&str, &str, &str, i32) = match norm.as_str() {
            "cs" | "cz" | "cs-cz" => ("cs-CZ", "cs", "Europe/Prague", -60),
            "sk" | "sk-sk" => ("sk-SK", "sk", "Europe/Bratislava", -60),
            "de" | "de-de" => ("de-DE", "de", "Europe/Berlin", -60),
            "at" | "de-at" => ("de-AT", "de", "Europe/Vienna", -60),
            "ch" | "de-ch" => ("de-CH", "de", "Europe/Zurich", -60),
            "fr" | "fr-fr" => ("fr-FR", "fr", "Europe/Paris", -60),
            "it" | "it-it" => ("it-IT", "it", "Europe/Rome", -60),
            "es" | "es-es" => ("es-ES", "es", "Europe/Madrid", -60),
            "pt" | "pt-pt" => ("pt-PT", "pt", "Europe/Lisbon", 0),
            "pl" | "pl-pl" => ("pl-PL", "pl", "Europe/Warsaw", -60),
            "hu" | "hu-hu" => ("hu-HU", "hu", "Europe/Budapest", -60),
            "da" | "dk" | "da-dk" => ("da-DK", "da", "Europe/Copenhagen", -60),
            "nl" | "nl-nl" => ("nl-NL", "nl", "Europe/Amsterdam", -60),
            "be" | "nl-be" => ("nl-BE", "nl", "Europe/Brussels", -60),
            "sv" | "se" | "sv-se" => ("sv-SE", "sv", "Europe/Stockholm", -60),
            "nb" | "no" | "nb-no" => ("nb-NO", "nb", "Europe/Oslo", -60),
            "fi" | "fi-fi" => ("fi-FI", "fi", "Europe/Helsinki", -120),
            "ro" | "ro-ro" => ("ro-RO", "ro", "Europe/Bucharest", -120),
            "bg" | "bg-bg" => ("bg-BG", "bg", "Europe/Sofia", -120),
            "lt" | "lt-lt" => ("lt-LT", "lt", "Europe/Vilnius", -120),
            "sl" | "si" | "sl-si" => ("sl-SI", "sl", "Europe/Ljubljana", -60),
            "sq" | "al" | "sq-al" => ("sq-AL", "sq", "Europe/Tirane", -60),
            "gb" | "uk" | "en-gb" => ("en-GB", "en", "Europe/London", 0),
            "ie" | "en-ie" => ("en-IE", "en", "Europe/Dublin", 0),
            "us" | "en-us" | "en" => ("en-US", "en", "America/New_York", 300),
            _ => {
                let mut cloned = self.clone();
                if !locale.trim().is_empty() {
                    let clean = locale.trim().replace('_', "-");
                    let short = clean.split('-').next().unwrap_or("en").to_owned();
                    cloned.accept_language = format!("{clean},{short};q=0.9,en;q=0.8");
                    cloned.locale.language = clean.clone();
                    cloned.locale.languages = vec![clean, short, "en".to_owned()];
                }
                return cloned;
            }
        };
        let mut cloned = self.clone();
        cloned.accept_language = if base == "en" {
            format!("{lang},en;q=0.9")
        } else {
            format!("{lang},{base};q=0.9,en;q=0.8")
        };
        cloned.locale = LocaleConfig {
            language: lang.to_owned(),
            languages: if base == "en" {
                vec![lang.to_owned(), "en".to_owned()]
            } else {
                vec![lang.to_owned(), base.to_owned(), "en".to_owned()]
            },
            timezone: tz.to_owned(),
            timezone_offset_minutes: offset_min,
        };
        cloned
    }

    /// The operating system the `user_agent` claims, or `None` if the string
    /// names none we know (Android and iOS are not supported personas).
    pub fn ua_os(&self) -> Option<OsFamily> {
        let ua = self.user_agent.as_str();
        if ua.contains("Android") || ua.contains("iPhone") || ua.contains("iPad") {
            None
        } else if ua.contains("Windows NT") {
            Some(OsFamily::Windows)
        } else if ua.contains("Macintosh") || ua.contains("Mac OS X") {
            Some(OsFamily::Macos)
        } else if ua.contains("Linux") || ua.contains("X11") {
            Some(OsFamily::Linux)
        } else {
            None
        }
    }
}

/// The desktop operating system a persona claims. Picks the TCP/IP stack
/// behaviour on the wire (`profiles/tcp/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    Windows,
    Macos,
    Linux,
}

impl OsFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
        }
    }
}

impl fmt::Display for OsFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OsFamily {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "windows" | "win" => Ok(Self::Windows),
            "macos" | "mac" | "darwin" => Ok(Self::Macos),
            "linux" => Ok(Self::Linux),
            _ => Err(format!("unknown os: {s:?}")),
        }
    }
}

/// The real browser a persona claims to be. Each family builds its own
/// binary with the matching JS engine, IDL set and network fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserFamily {
    /// V8, Chromium IDL, BoringSSL Chrome ClientHello, Chrome H2 settings.
    Chrome,
    /// SpiderMonkey, Gecko IDL, Firefox/NSS-style ClientHello, Firefox H2 settings.
    Firefox,
}

impl BrowserFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
        }
    }
}

impl fmt::Display for BrowserFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownFamily(pub String);

impl fmt::Display for UnknownFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown browser family: {:?}", self.0)
    }
}

impl std::error::Error for UnknownFamily {}

impl FromStr for BrowserFamily {
    type Err = UnknownFamily;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "chrome" | "chromium" => Ok(Self::Chrome),
            "firefox" | "gecko" => Ok(Self::Firefox),
            _ => Err(UnknownFamily(s.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_personas_pass_all_consistency_rules() {
        assert_eq!(Persona::default_chrome().validate(), Ok(()));
        assert_eq!(Persona::default_firefox().validate(), Ok(()));
    }

    #[test]
    fn persona_v2_json_round_trip() {
        let p = Persona::default_chrome();
        let json = serde_json::to_string_pretty(&p).unwrap();
        let parsed = Persona::from_json_str(&json).unwrap();
        assert_eq!(parsed, p);
    }

    #[test]
    fn persona_v1_without_family_loads_as_firefox() {
        let v1 = r#"{
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
            "accept_language": "en-US,en;q=0.5",
            "tls_profile_id": "firefox_128_win10"
        }"#;
        let p = Persona::from_json_str(v1).unwrap();
        assert_eq!(p.family, BrowserFamily::Firefox);
    }

    #[test]
    fn validator_catches_cross_layer_contradictions() {
        let mut bad = Persona::default_chrome();
        bad.tcp_profile_id = "linux_6".into();
        bad.hardware.gpu_renderer = "Apple M2 Pro".into();
        bad.screen.avail_height = bad.screen.height + 50;
        let errs = bad.validate().unwrap_err();
        let rules: Vec<&str> = errs.iter().map(|e| e.rule).collect();
        assert!(rules.contains(&"R04"));
        assert!(rules.contains(&"R05"));
        assert!(rules.contains(&"R06"));
    }

    #[test]
    fn family_round_trip() {
        for f in [BrowserFamily::Chrome, BrowserFamily::Firefox] {
            assert_eq!(f.as_str().parse::<BrowserFamily>(), Ok(f));
        }
        assert!("safari".parse::<BrowserFamily>().is_err());
    }

    #[test]
    fn ua_os_follows_the_user_agent() {
        let mut p = Persona::default_chrome();
        assert_eq!(p.ua_os(), Some(OsFamily::Windows));
        p.user_agent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36".into();
        assert_eq!(p.ua_os(), Some(OsFamily::Macos));
        p.user_agent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36".into();
        assert_eq!(p.ua_os(), Some(OsFamily::Linux));
        p.user_agent = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36".into();
        assert_eq!(p.ua_os(), None);
    }

    #[test]
    fn os_family_round_trip() {
        for o in [OsFamily::Windows, OsFamily::Macos, OsFamily::Linux] {
            assert_eq!(o.as_str().parse::<OsFamily>(), Ok(o));
        }
        assert!("beos".parse::<OsFamily>().is_err());
    }

    #[test]
    fn with_locale_produces_valid_consistent_personas() {
        let base = Persona::default_chrome();
        for loc in ["cs-CZ", "de-AT", "fr-FR", "it-IT", "da-DK", "en-GB"] {
            let derived = base.with_locale(loc);
            assert!(
                derived.validate().is_ok(),
                "with_locale({loc}) failed validation: {:?}",
                derived.validate()
            );
            assert!(derived.accept_language.starts_with(loc));
            assert_eq!(derived.locale.language, loc);
        }
    }
}
