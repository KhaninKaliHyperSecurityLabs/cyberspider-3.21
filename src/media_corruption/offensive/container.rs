// media/container.rs
//! コンテナ箱の外科手術。author: khaninkali
//!
//! 画素には一切触らない。MP4/WebM の *索引* を壊す。
//! moov は stco/stsz でサンプルの位置と長さを約束している。
//! その約束だけを嘘にして、実データは残す。
//!
//! 転送側は moov を先に読んでから mdat を読む。
//! だから索引の嘘はデコード段で初めて表面化する。
//! 前面の sniff は ftyp しか見ないので、ここは素通りする。

use anyhow::{bail, Result};
use rand::rngs::SmallRng;
use rand::Rng;

use super::corrupt::{find, in_bounds, magic_intact, Corruptor, Expect, Family, Variant};
use super::sample::{MediaKind, Sample};

/// 8 バイトヘッダ前提の箱参照。largesize は別扱い。
#[derive(Clone, Copy)]
struct Bx {
    off: usize,
    size: usize,
    kind: [u8; 4],
}

/// 平坦な箱列を読む。size==0 は EOF まで、size==1 は 64bit。
/// 壊れていればそこで打ち切る。例外は投げない。
fn walk(buf: &[u8]) -> Vec<Bx> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= buf.len() {
        let s = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as usize;
        let kind = [buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]];
        match s {
            0 => {
                out.push(Bx {
                    off: i,
                    size: buf.len() - i,
                    kind,
                });
                break;
            }
            1 => {
                if !in_bounds(buf, i, 16) {
                    break;
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(&buf[i + 8..i + 16]);
                let big = u64::from_be_bytes(b) as usize;
                if big < 16 || !in_bounds(buf, i, big) {
                    break;
                }
                out.push(Bx {
                    off: i,
                    size: big,
                    kind,
                });
                i += big;
            }
            _ => {
                if s < 8 || !in_bounds(buf, i, s) {
                    break;
                }
                out.push(Bx {
                    off: i,
                    size: s,
                    kind,
                });
                i += s;
            }
        }
    }
    out
}

/// 親箱の payload を子箱として走査する。
fn children(buf: &[u8], parent: Bx) -> Vec<Bx> {
    let start = parent.off + 8;
    let end = parent.off + parent.size;
    if start >= end || end > buf.len() {
        return Vec::new();
    }
    walk(&buf[start..end])
        .into_iter()
        .map(|b| Bx {
            off: b.off + start,
            ..b
        })
        .collect()
}

/// moov から stbl まで降りる。trak は複数あり得るので全部返す。
fn stbls(buf: &[u8]) -> Vec<Bx> {
    let mut found = Vec::new();
    let Some(moov) = walk(buf).into_iter().find(|b| &b.kind == b"moov") else {
        return found;
    };
    for trak in children(buf, moov)
        .into_iter()
        .filter(|b| &b.kind == b"trak")
    {
        let Some(mdia) = children(buf, trak).into_iter().find(|b| &b.kind == b"mdia") else {
            continue;
        };
        let Some(minf) = children(buf, mdia).into_iter().find(|b| &b.kind == b"minf") else {
            continue;
        };
        if let Some(stbl) = children(buf, minf).into_iter().find(|b| &b.kind == b"stbl") {
            found.push(stbl);
        }
    }
    found
}

#[derive(Debug)]
pub struct StcoDesync;

impl Corruptor for StcoDesync {
    fn name(&self) -> &'static str {
        "container.stco_desync"
    }
    fn family(&self) -> Family {
        Family::Container
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Mp4]
    }

    fn applies(&self, s: &Sample) -> bool {
        !stbls(&s.bytes).is_empty()
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let mut out = s.bytes.to_vec();
        let stbl = *stbls(&out)
            .first()
            .ok_or_else(|| anyhow::anyhow!("stbl 無し"))?;
        let kids = children(&out, stbl);

        // co64 を優先。8 バイト幅の方が壊れても読める。
        if let Some(t) = kids.iter().find(|b| &b.kind == b"co64") {
            patch_co(&mut out, *t, 8, rng)?;
            return Ok(vec![Variant {
                family: Family::Container,
                corruptor: self.name(),
                bytes: out,
                expect: Expect::AcceptedCorrupt,
                note: "co64 のチャンク位置を全てずらした。索引だけ嘘、mdat は無傷",
            }]);
        }
        let t = kids
            .iter()
            .find(|b| &b.kind == b"stco")
            .ok_or_else(|| anyhow::anyhow!("stco/co64 無し"))?;
        let n = patch_co(&mut out, *t, 4, rng)?;
        if n == 0 {
            bail!("エントリ 0 件");
        }
        Ok(vec![Variant {
            family: Family::Container,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::AcceptedCorrupt,
            note: "stco 全エントリに +0x100 のずれを注入。境界はまだ内側",
        }])
    }
}

/// stco/co64 の位置表を書き換える。戻り値は書き換えた件数。
fn patch_co(buf: &mut [u8], b: Bx, width: usize, rng: &mut SmallRng) -> Result<usize> {
    // payload: version/flags 4 + count 4 + 位置 * n
    let count_off = b.off + 8 + 4;
    if !in_bounds(buf, count_off, 4) {
        bail!("count が範囲外");
    }
    let mut cb = [0u8; 4];
    cb.copy_from_slice(&buf[count_off..count_off + 4]);
    let n = u32::from_be_bytes(cb) as usize;
    let table = count_off + 4;

    let mut done = 0usize;
    for i in 0..n {
        let p = table + i * width;
        if !in_bounds(buf, p, width) {
            break;
        }
        if width == 4 {
            let mut v = [0u8; 4];
            v.copy_from_slice(&buf[p..p + 4]);
            let old = u32::from_be_bytes(v);
            // 小さめのずれ。大きくすると別サンプルに飛んで即エラーになる。
            let delta = rng.gen_range(0x40..0x400u32);
            buf[p..p + 4].copy_from_slice(&old.wrapping_add(delta).to_be_bytes());
        } else {
            let mut v = [0u8; 8];
            v.copy_from_slice(&buf[p..p + 8]);
            let old = u64::from_be_bytes(v);
            let delta = rng.gen_range(0x40..0x400u64);
            buf[p..p + 8].copy_from_slice(&old.wrapping_add(delta).to_be_bytes());
        }
        done += 1;
    }
    Ok(done)
}

#[derive(Debug)]
pub struct MoovReorder;

impl Corruptor for MoovReorder {
    fn name(&self) -> &'static str {
        "container.moov_reorder"
    }
    fn family(&self) -> Family {
        Family::Container
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Mp4]
    }

    fn applies(&self, s: &Sample) -> bool {
        let top = walk(&s.bytes);
        top.iter().any(|b| &b.kind == b"moov") && top.iter().any(|b| &b.kind == b"mdat")
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let top = walk(&s.bytes);
        let (Some(moov), Some(mdat)) = (
            top.iter().position(|b| &b.kind == b"moov"),
            top.iter().position(|b| &b.kind == b"mdat"),
        ) else {
            bail!("moov/mdat が揃わない");
        };
        if moov < mdat {
            // 既に先頭。末尾へ送る。
        } else {
            // mdat が先。moov を前に出す。両方向を作る。
        }

        let mut out = Vec::with_capacity(s.bytes.len());
        let mut order: Vec<usize> = (0..top.len()).collect();
        if moov < mdat {
            order.retain(|&i| i != moov);
            order.push(moov);
        } else {
            order.retain(|&i| i != moov);
            order.insert(0, moov);
        }
        for i in order {
            let b = top[i];
            out.extend_from_slice(&s.bytes[b.off..b.off + b.size]);
        }

        if !magic_intact(MediaKind::Mp4, &out) {
            bail!("ftyp が先頭から外れた");
        }
        Ok(vec![Variant {
            family: Family::Container,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::AcceptedCorrupt,
            note: "moov を mdat の反対側へ移動。moov 先行なら末尾送り、後行なら先頭送り",
        }])
    }
}

#[derive(Debug)]
pub struct BoxSizeLie;

impl Corruptor for BoxSizeLie {
    fn name(&self) -> &'static str {
        "container.box_size_lie"
    }
    fn family(&self) -> Family {
        Family::Container
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Mp4]
    }

    fn applies(&self, s: &Sample) -> bool {
        walk(&s.bytes)
            .iter()
            .any(|b| &b.kind == b"mdat" && b.size > 16)
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let mut out = s.bytes.to_vec();
        let t = *walk(&out)
            .iter()
            .find(|b| &b.kind == b"mdat")
            .ok_or_else(|| anyhow::anyhow!("mdat 無し"))?;
        // 宣言サイズだけ膨らませる。実体はそのまま。
        // 次箱の位置がずれるので、索引もろとも信用できなくなる。
        let lie = t.size + rng.gen_range(0x1000..0x10000usize);
        out[t.off..t.off + 4].copy_from_slice(&(lie as u32).to_be_bytes());
        Ok(vec![Variant {
            family: Family::Container,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::RejectServerError,
            note: "mdat の宣言サイズを実体より大きく偽装。後続箱の位置が全てずれる",
        }])
    }
}

#[derive(Debug)]
pub struct WebmSegmentLie;

impl Corruptor for WebmSegmentLie {
    fn name(&self) -> &'static str {
        "container.webm_segment_lie"
    }
    fn family(&self) -> Family {
        Family::Container
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Webm]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // Segment ID は 0x18 53 80 67。直後の vint サイズを幅そのままで最大化。
        let Some(p) = find(&s.bytes, &[0x18, 0x53, 0x80, 0x67]) else {
            bail!("Segment 無し");
        };
        let sz = p + 4;
        if sz >= s.bytes.len() {
            bail!("サイズ vint が範囲外");
        }
        let first = s.bytes[sz];
        if first == 0 {
            bail!("既に未知長");
        }
        let width = first.leading_zeros() as usize + 1;
        if width > 8 || !in_bounds(&s.bytes, sz, width) {
            bail!("vint 幅が不正");
        }
        let mut out = s.bytes.to_vec();
        // 先頭バイトはマーカービットだけ残し、以降を 0xFF で埋める。
        out[sz] = 0x80u8 >> (width - 1);
        for i in 1..width {
            out[sz + i] = 0xFF;
        }
        Ok(vec![Variant {
            family: Family::Container,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::RejectServerError,
            note: "EBML Segment サイズを同一幅で最大化。読み手は EOF まで待ち続ける",
        }])
    }
}
