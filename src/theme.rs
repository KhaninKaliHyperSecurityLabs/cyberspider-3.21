//! Evergreen visual language for CyberSpider.
//!
//! The palette is built from traditional Japanese evergreen/forest colours.
//! It is deliberately dependency-free: every colour is emitted as a 24-bit
//! ANSI sequence so the banner and the live spinner keep the same look on any
//! truecolour terminal.
//!
//! Palette references:
//!   深緑   fukamidori      deep forest green
//!   常磐色 tokiwa-iro      evergreen
//!   常磐緑 tokiwa-midori   evergreen green
//!   若竹色 wakatake-iro    young bamboo
//!   山葵色 wasabi-iro      wasabi
//!   月白   geppaku         moon white
//!   桜色   sakura-iro      cherry blossom
//!   朱色   shu-iro         vermilion
//!   茜色   akane-iro       madder red
//!   藍色   ai-iro          indigo

pub type Rgb = (u8, u8, u8);

pub const FUKAMIDORI: Rgb = (0, 55, 46);
pub const TOKIWA: Rgb = (0, 123, 67);
pub const TOKIWA_MIDORI: Rgb = (2, 135, 96);
pub const WAKATAKE: Rgb = (104, 190, 141);
pub const WASABI: Rgb = (168, 201, 127);
pub const GEPPAKU: Rgb = (234, 244, 252);
pub const SAKURA: Rgb = (252, 228, 236);
pub const SHU: Rgb = (235, 97, 1);
pub const AKANE: Rgb = (185, 64, 71);
pub const AI: Rgb = (38, 67, 72);
pub const PURE_YELLOW: Rgb = (255, 255, 0);
pub const PURE_ORANGE: Rgb = (255, 127, 0);
pub const PURE_RED: Rgb = (255, 0, 0);
pub const HINOMARU_RED: Rgb = (188, 0, 45);

/// Main evergreen ramp: forest -> pine -> bamboo -> wasabi -> moon white.
pub const EVERGREEN: &[Rgb] = &[FUKAMIDORI, TOKIWA, TOKIWA_MIDORI, WAKATAKE, WASABI, GEPPAKU];

/// Dim ramp for borders and secondary chrome.
pub const EVERGREEN_DIM: &[Rgb] = &[AI, FUKAMIDORI, TOKIWA, TOKIWA_MIDORI];

/// Alert ramp: Hinomaru red -> pure red -> pure orange -> pure yellow.
pub const ALERT: &[Rgb] = &[HINOMARU_RED, PURE_RED, PURE_ORANGE, PURE_YELLOW];

/// Blossom accent used sparingly for the flower symbol and version strings.
pub const BLOSSOM: &[Rgb] = &[SAKURA, (196, 167, 231), GEPPAKU];

// ── Rosé Pine ───────────────────────────────────────────────────────────────
// The official Rosé Pine palette, used verbatim as the accent layer in the
// evergreen banner. Keeping the hex values exact avoids the washed-out
// approximations the old theme drifted into.
pub const RP_BASE: Rgb = (0x19, 0x17, 0x24);
pub const RP_SURFACE: Rgb = (0x1f, 0x1d, 0x2e);
pub const RP_OVERLAY: Rgb = (0x26, 0x23, 0x3a);
pub const RP_MUTED: Rgb = (0x6e, 0x6a, 0x86);
pub const RP_SUBTLE: Rgb = (0x90, 0x8c, 0xaa);
pub const RP_TEXT: Rgb = (0xe0, 0xde, 0xf4);
pub const RP_LOVE: Rgb = (0xeb, 0x6f, 0x92);
pub const RP_GOLD: Rgb = (0xf6, 0xc1, 0x77);
pub const RP_ROSE: Rgb = (0xeb, 0xbc, 0xba);
pub const RP_PINE: Rgb = (0x31, 0x74, 0x8f);
pub const RP_FOAM: Rgb = (0x9c, 0xcf, 0xd8);
pub const RP_IRIS: Rgb = (0xc4, 0xa7, 0xe7);
pub const RP_HIGHLIGHT_LOW: Rgb = (0x21, 0x20, 0x2e);
pub const RP_HIGHLIGHT_MED: Rgb = (0x40, 0x3d, 0x52);
pub const RP_HIGHLIGHT_HIGH: Rgb = (0x52, 0x4f, 0x67);

/// Banner gradients. The evergreen logo stays entirely green; pure yellow,
/// orange, red, and Hinomaru red supply the blossom/warning accents.
pub const EVERGREEN_LOGO: &[Rgb] = &[FUKAMIDORI, TOKIWA, TOKIWA_MIDORI, WAKATAKE, WASABI];
pub const EVERGREEN_INFO: &[Rgb] = &[TOKIWA, TOKIWA_MIDORI, WAKATAKE, WASABI];
pub const ROSEPINE_WARNING: &[Rgb] = &[HINOMARU_RED, PURE_RED, PURE_ORANGE, PURE_YELLOW];
pub const ROSEPINE_BLOSSOM: &[Rgb] = &[PURE_YELLOW, PURE_ORANGE, PURE_RED, HINOMARU_RED];

pub const RESET: &str = "\x1b[0m";

#[inline]
pub fn fg(rgb: Rgb) -> String {
    format!("\x1b[38;2;{};{};{}m", rgb.0, rgb.1, rgb.2)
}

#[inline]
pub fn paint_solid(text: &str, rgb: Rgb) -> String {
    format!("{}{}{}", fg(rgb), text, RESET)
}

#[inline]
pub fn lerp(a: Rgb, b: Rgb, t: f64) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f64 + (y as f64 - x as f64) * t).round() as u8;
    (f(a.0, b.0), f(a.1, b.1), f(a.2, b.2))
}

/// Sample a multi-stop gradient at `t` in the range 0.0..=1.0.
pub fn sample(stops: &[Rgb], t: f64) -> Rgb {
    if stops.is_empty() {
        return GEPPAKU;
    }
    if stops.len() == 1 {
        return stops[0];
    }
    let t = t.clamp(0.0, 1.0);
    let scaled = t * (stops.len() - 1) as f64;
    let idx = scaled.floor() as usize;
    let frac = scaled - idx as f64;
    if idx >= stops.len() - 1 {
        *stops.last().unwrap_or(&GEPPAKU)
    } else {
        lerp(stops[idx], stops[idx + 1], frac)
    }
}

/// Paint `text` with a horizontal multi-stop gradient.
pub fn paint(text: &str, stops: &[Rgb]) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let denom = (chars.len().saturating_sub(1)).max(1) as f64;
    let mut out = String::with_capacity(text.len() * 4);
    for (i, ch) in chars.iter().enumerate() {
        if *ch == ' ' || *ch == '\t' {
            out.push(*ch);
            continue;
        }
        let rgb = sample(stops, i as f64 / denom);
        out.push_str(&fg(rgb));
        out.push(*ch);
    }
    out.push_str(RESET);
    out
}

/// FNV-1a hash, used only to seed the decorative hexdump stream.
pub fn hash_bytes(input: &str) -> [u8; 16] {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = [0u8; 16];
    let mut x = h;
    for byte in out.iter_mut() {
        *byte = (x & 0xff) as u8;
        x = x.rotate_right(7) ^ 0x9e37_79b9_7f4a_7c15;
    }
    out
}

/// Compact hexdump used by the live spinner, e.g. `3c 21 44 4f 43 54 59 50`.
pub fn compact_hex(bytes: &[u8], max: usize) -> String {
    bytes
        .iter()
        .take(max)
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Full hexdump row with ASCII gutter.
pub fn hexdump_row(bytes: &[u8], offset: usize, max: usize) -> String {
    let slice = &bytes[..bytes.len().min(max)];
    let hex = slice
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ");
    let ascii: String = slice
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    format!(
        "{:04x}  {:<width$} |{}|",
        offset,
        hex,
        ascii,
        width = max * 3
    )
}

/// Truncate to `max` visible characters, appending an ellipsis.
pub fn truncate(text: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Pad to `width` visible characters (ANSI must be applied afterwards).
pub fn pad_visible(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count >= width {
        truncate(text, width)
    } else {
        let mut out = text.to_string();
        out.push_str(&" ".repeat(width - count));
        out
    }
}
