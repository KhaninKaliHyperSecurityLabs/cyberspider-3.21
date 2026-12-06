// media/oracle.rs
//! 応答の判定。author: khaninkali
//!
//! ここが framework の目。判定が甘いと全部が「成功」に見える。
//! だから状態コードだけでは決めない。本文を sniff し、
//! 宣言された種別と突き合わせ、長さの変化も見る。
//!
//! 家族ごとに信頼度を EMA で持ち、外した家族は自動で後ろへ沈む。
//! 明示的な黒名单は要らない。

use std::collections::HashMap;
use std::time::Duration;

use super::corrupt::Family;
use super::sample::MediaKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// 素通り。差分なし。
    Accepted,
    /// 受理されたが中身が違う。本命。
    AcceptedCorrupt,
    /// 前面で弾かれた。
    Rejected,
    /// 4xx だが理由が形式でなく大きさ等。
    SoftFail,
    /// 5xx。実装の脆さ。
    ServerError,
    /// 応答が返らない。
    Stall,
    /// 429。判定材料にならない。
    RateLimited,
}

impl Verdict {
    pub fn is_informative(self) -> bool {
        !matches!(self, Verdict::RateLimited)
    }
}

/// 状態コード・本文・経過時間から判定する。
/// `declared` は送った種別。返ってきた本文と食い違えば改竄成立。
pub fn classify(
    status: u16,
    body: &[u8],
    declared: MediaKind,
    elapsed: Duration,
    stall_after: Duration,
) -> Verdict {
    if elapsed >= stall_after && body.is_empty() {
        return Verdict::Stall;
    }
    match status {
        429 => Verdict::RateLimited,
        500..=599 => Verdict::ServerError,
        400..=499 => {
            // 本文に大きさ/寸法の語があれば形式では弾かれていない。
            let lower = String::from_utf8_lossy(&body[..body.len().min(2048)]).to_lowercase();
            let sizeish = [
                "too large",
                "dimension",
                "resolution",
                "exceed",
                "size limit",
            ]
            .iter()
            .any(|k| lower.contains(k));
            if sizeish {
                Verdict::SoftFail
            } else {
                Verdict::Rejected
            }
        }
        200..=299 => {
            if body.is_empty() {
                return Verdict::SoftFail;
            }
            let got = MediaKind::sniff(body);
            // 種別がすり替わった、または極端に短い → 受理されたが壊れている。
            if got != declared || body.len() < 32 {
                Verdict::AcceptedCorrupt
            } else {
                Verdict::Accepted
            }
        }
        _ => Verdict::SoftFail,
    }
}

/// CDN のキャッシュ判定。ヒットなら転送層は検証していない。
#[derive(Debug, Default, Clone, Copy)]
pub struct CacheProbe {
    pub hit: bool,
    pub age: Option<u64>,
    pub served_as: Option<MediaKind>,
}

pub fn probe_cache(headers: &HashMap<String, String>) -> CacheProbe {
    let get = |k: &str| headers.get(k).map(|v| v.as_str());
    let hit = get("x-cache")
        .map(|v| v.to_lowercase().contains("hit"))
        .or_else(|| get("cf-cache-status").map(|v| v.eq_ignore_ascii_case("hit")))
        .or_else(|| get("x-proxy-cache").map(|v| v.to_lowercase().contains("hit")))
        .unwrap_or(false);
    CacheProbe {
        hit,
        age: get("age").and_then(|v| v.parse().ok()),
        served_as: get("content-type").and_then(|v| {
            let l = v.to_lowercase();
            if l.contains("html") {
                Some(MediaKind::Svg)
            } else if l.contains("jpeg") {
                Some(MediaKind::Jpeg)
            } else if l.contains("png") {
                Some(MediaKind::Png)
            } else if l.contains("gif") {
                Some(MediaKind::Gif)
            } else if l.contains("webp") {
                Some(MediaKind::Webp)
            } else {
                None
            }
        }),
    }
}

/// 家族ごとの信頼度。1.0 が基準、高いほど早く撃つ。
#[derive(Debug)]
pub struct Oracle {
    conf: HashMap<Family, f32>,
    stall_after: Duration,
}

impl Oracle {
    pub fn new(stall_after: Duration) -> Self {
        Self {
            conf: HashMap::new(),
            stall_after,
        }
    }

    pub fn stall_after(&self) -> Duration {
        self.stall_after
    }

    /// 家族の重み係数。低いほど前に来る。
    pub fn bias(&self, f: Family) -> f32 {
        let c = self.conf.get(&f).copied().unwrap_or(1.0);
        (1.0 / c).clamp(0.2, 5.0)
    }

    /// 結果を反映する。指数移動平均、係数は控えめ。
    pub fn record(&mut self, f: Family, v: Verdict) {
        let step = match v {
            Verdict::AcceptedCorrupt => 0.18,
            Verdict::Stall => 0.10,
            Verdict::ServerError => 0.05,
            Verdict::SoftFail => 0.0,
            Verdict::Accepted => -0.02,
            Verdict::Rejected => -0.08,
            Verdict::RateLimited => -0.12,
        };
        let e = self.conf.entry(f).or_insert(1.0);
        *e = (*e + step).clamp(0.15, 4.0);
    }

    /// 現状の並び。デバッグと report 用。
    pub fn ranking(&self) -> Vec<(Family, f32)> {
        let mut v: Vec<(Family, f32)> =
            self.conf.iter().map(|(k, _)| (*k, self.bias(*k))).collect();
        v.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        v
    }
}
