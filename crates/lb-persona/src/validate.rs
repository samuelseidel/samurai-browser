//! Persona consistency rules (R01–R10) preventing self-contradictory browser
//! fingerprints before a browsing context starts.

use std::fmt;

use crate::{BrowserFamily, OsFamily, Persona};

/// A single persona consistency violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyError {
    pub rule: &'static str,
    pub message: String,
}

impl fmt::Display for ConsistencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.rule, self.message)
    }
}

impl std::error::Error for ConsistencyError {}

/// Validate internal consistency across network, OS, screen, hardware, locale,
/// and family fields. Returns all violations found.
pub fn validate(p: &Persona) -> Result<(), Vec<ConsistencyError>> {
    let mut errs = Vec::new();
    let mut fail = |rule: &'static str, msg: String| {
        errs.push(ConsistencyError { rule, message: msg });
    };

    // R01: User-Agent must match BrowserFamily.
    match p.family {
        BrowserFamily::Chrome => {
            if !p.user_agent.contains("Chrome/") || p.user_agent.contains("Firefox/") {
                fail(
                    "R01",
                    format!(
                        "chrome persona user_agent does not look like Chrome: {:?}",
                        p.user_agent
                    ),
                );
            }
        }
        BrowserFamily::Firefox => {
            if !p.user_agent.contains("Firefox/") || p.user_agent.contains("Chrome/") {
                fail(
                    "R01",
                    format!(
                        "firefox persona user_agent does not look like Firefox: {:?}",
                        p.user_agent
                    ),
                );
            }
        }
    }

    // R02: Client hints are Chrome-only.
    match p.family {
        BrowserFamily::Chrome => {
            if p.sec_ch_ua.is_none() || p.sec_ch_ua_platform.is_none() {
                fail(
                    "R02",
                    "chrome persona must set sec_ch_ua and sec_ch_ua_platform".into(),
                );
            }
        }
        BrowserFamily::Firefox => {
            if p.sec_ch_ua.is_some()
                || p.sec_ch_ua_platform.is_some()
                || p.sec_ch_ua_mobile.is_some()
            {
                fail(
                    "R02",
                    "firefox persona must not send sec-ch-ua* client hints".into(),
                );
            }
        }
    }

    // R03: TLS profile id family prefix matches BrowserFamily.
    let tls_lower = p.tls_profile_id.to_ascii_lowercase();
    let expected_tls_prefix = p.family.as_str();
    if !tls_lower.starts_with(expected_tls_prefix) {
        fail(
            "R03",
            format!(
                "tls_profile_id {:?} does not match family {}",
                p.tls_profile_id, p.family
            ),
        );
    }

    // R04: OS consistency across User-Agent, TCP profile, sec-ch-ua-platform, and navigator.platform.
    if let Some(ua_os) = p.ua_os() {
        let tcp_lower = p.tcp_profile_id.to_ascii_lowercase();
        let tcp_matches = match ua_os {
            OsFamily::Windows => tcp_lower.starts_with("windows"),
            OsFamily::Macos => tcp_lower.starts_with("macos"),
            OsFamily::Linux => tcp_lower.starts_with("linux"),
        };
        if !tcp_matches {
            fail(
                "R04",
                format!(
                    "tcp_profile_id {:?} contradicts User-Agent OS {ua_os}",
                    p.tcp_profile_id
                ),
            );
        }
        if let Some(ch_plat) = &p.sec_ch_ua_platform {
            let plat_l = ch_plat.to_ascii_lowercase();
            let plat_ok = match ua_os {
                OsFamily::Windows => plat_l.contains("windows"),
                OsFamily::Macos => plat_l.contains("mac"),
                OsFamily::Linux => plat_l.contains("linux"),
            };
            if !plat_ok {
                fail(
                    "R04",
                    format!("sec_ch_ua_platform {ch_plat:?} contradicts User-Agent OS {ua_os}"),
                );
            }
        }
        let nav_plat = p.hardware.platform.as_str();
        let nav_ok = match ua_os {
            OsFamily::Windows => nav_plat == "Win32",
            OsFamily::Macos => nav_plat == "MacIntel",
            OsFamily::Linux => nav_plat.starts_with("Linux"),
        };
        if !nav_ok {
            fail(
                "R04",
                format!("navigator.platform {nav_plat:?} contradicts User-Agent OS {ua_os}"),
            );
        }

        // R05: GPU renderer vs OS sanity (no Apple GPU on Windows/Linux, no Direct3D on macOS/Linux).
        let renderer_l = p.hardware.gpu_renderer.to_ascii_lowercase();
        if ua_os != OsFamily::Macos && renderer_l.contains("apple m") {
            fail(
                "R05",
                format!(
                    "gpu_renderer {:?} claims Apple Silicon on {ua_os}",
                    p.hardware.gpu_renderer
                ),
            );
        }
        if ua_os != OsFamily::Windows && renderer_l.contains("direct3d") {
            fail(
                "R05",
                format!(
                    "gpu_renderer {:?} claims Direct3D on {ua_os}",
                    p.hardware.gpu_renderer
                ),
            );
        }
    }

    // R06: Screen geometry invariants.
    let s = &p.screen;
    if s.width == 0 || s.height == 0 {
        fail("R06", "screen width and height must be > 0".into());
    }
    if s.avail_width > s.width || s.avail_height > s.height {
        fail(
            "R06",
            format!(
                "avail ({}x{}) exceeds screen ({}x{})",
                s.avail_width, s.avail_height, s.width, s.height
            ),
        );
    }
    if s.inner_width > s.width || s.inner_height > s.height {
        fail(
            "R06",
            format!(
                "viewport ({}x{}) exceeds screen ({}x{})",
                s.inner_width, s.inner_height, s.width, s.height
            ),
        );
    }
    if s.device_pixel_ratio <= 0.0 || s.device_pixel_ratio > 4.0 {
        fail(
            "R06",
            format!("invalid device_pixel_ratio {}", s.device_pixel_ratio),
        );
    }
    if !matches!(s.color_depth, 24 | 30 | 32) {
        fail("R06", format!("unusual color_depth {}", s.color_depth));
    }

    // R07: Hardware concurrency & memory bounds.
    if p.hardware.concurrency == 0 || p.hardware.concurrency > 128 {
        fail(
            "R07",
            format!(
                "hardware concurrency {} out of range",
                p.hardware.concurrency
            ),
        );
    }
    if !matches!(p.hardware.device_memory, 1 | 2 | 4 | 8 | 16 | 32) {
        fail(
            "R07",
            format!(
                "device_memory {} must be a standard power-of-two GiB value",
                p.hardware.device_memory
            ),
        );
    }

    // R08: Locale primary language matches Accept-Language header.
    let primary_hdr = p
        .accept_language
        .split(',')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if primary_hdr.is_empty() {
        fail("R08", "accept_language header must not be empty".into());
    } else if !p.locale.language.eq_ignore_ascii_case(primary_hdr) {
        fail(
            "R08",
            format!(
                "locale.language {:?} does not match primary accept_language {:?}",
                p.locale.language, primary_hdr
            ),
        );
    }

    // R09: Timezone must look like a valid IANA zone or UTC.
    if p.locale.timezone.is_empty()
        || (!p.locale.timezone.contains('/') && p.locale.timezone != "UTC")
    {
        fail(
            "R09",
            format!("invalid IANA timezone {:?}", p.locale.timezone),
        );
    }

    // R10: Non-empty font allowlist.
    if p.fonts.is_empty() {
        fail("R10", "persona fonts allowlist must not be empty".into());
    }

    if errs.is_empty() { Ok(()) } else { Err(errs) }
}
