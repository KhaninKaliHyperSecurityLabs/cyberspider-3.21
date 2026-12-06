// media/checksum.rs
//! 構造は正しい、検査だけ嘘。author: khaninkali
//!
//! ここは「どの層が検証しているか」を測る家族。
//! CRC を無視する実装なら素通りし、見る実装なら 4xx で落ちる。
//! どちらに転んでも情報になるので、安い割に歩留まりがいい。
//!
//! 復号器の厳格さを測るので、bomb より先に撃って構わない。

use anyhow::{bail, Result};
use rand::rngs::SmallRng;
use rand::Rng;

use super::corrupt::{crc32, in_bounds, Corruptor, Expect, Family, Variant};
use super::sample::{MediaKind, Sample};

/// PNG チャンク 1 個。crc_off は必ず data の直後。
struct Chunk {
    kind: [u8; 4],
    data_off: usize,
    data_len: usize,
    crc_off: usize,
}

/// 署名の後ろからチャンクを列挙する。壊れていれば打ち切る。
fn chunks(buf: &[u8]) -> Vec<Chunk> {
    let mut out = Vec::new();
    let mut i = 8usize; // 署名は 8 バイト
    while i + 12 <= buf.len() {
        let n = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as usize;
        let kind = [buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]];
        let data_off = i + 8;
        if !in_bounds(buf, data_off, n) || !in_bounds(buf, data_off + n, 4) {
            break;
        }
        out.push(Chunk {
            kind,
            data_off,
            data_len: n,
            crc_off: data_off + n,
        });
        i = data_off + n + 4;
    }
    out
}

#[derive(Debug)]
pub struct PngCrcZero;

impl Corruptor for PngCrcZero {
    fn name(&self) -> &'static str {
        "checksum.png_crc_zero"
    }
    fn family(&self) -> Family {
        Family::Checksum
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Png]
    }

    fn applies(&self, s: &Sample) -> bool {
        chunks(&s.bytes).iter().any(|c| &c.kind == b"IDAT")
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let mut out = s.bytes.to_vec();
        let mut hit = 0usize;
        for c in chunks(&out) {
            if &c.kind == b"IDAT" {
                out[c.crc_off..c.crc_off + 4].copy_from_slice(&[0, 0, 0, 0]);
                hit += 1;
            }
        }
        if hit == 0 {
            bail!("IDAT 無し");
        }
        Ok(vec![Variant {
            family: Family::Checksum,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::RejectServerError,
            note: "IDAT の CRC を全ゼロ。長さは正しいまま、検査だけ落とす",
        }])
    }
}

#[derive(Debug)]
pub struct PngCrcFlip;

impl Corruptor for PngCrcFlip {
    fn name(&self) -> &'static str {
        "checksum.png_crc_flip"
    }
    fn family(&self) -> Family {
        Family::Checksum
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Png]
    }

    fn applies(&self, s: &Sample) -> bool {
        s.bytes.len() > 33
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // IHDR の CRC を 1 ビットだけ反転。正しい CRC に極めて近い値。
        let cs = chunks(&s.bytes);
        let ihdr = cs
            .iter()
            .find(|c| &c.kind == b"IHDR")
            .ok_or_else(|| anyhow::anyhow!("IHDR 無し"))?;
        let mut out = s.bytes.to_vec();
        let bit = rng.gen_range(0..32u32);
        out[ihdr.crc_off + (bit / 8) as usize] ^= 1u8 << (bit % 8);
        Ok(vec![Variant {
            family: Family::Checksum,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::RejectServerError,
            note: "IHDR CRC の 1 ビット反転。ほぼ正しい値なので目視で見落としやすい",
        }])
    }
}

#[derive(Debug)]
pub struct PngAdlerBreak;

impl Corruptor for PngAdlerBreak {
    fn name(&self) -> &'static str {
        "checksum.png_adler_break"
    }
    fn family(&self) -> Family {
        Family::Checksum
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Png]
    }

    fn applies(&self, s: &Sample) -> bool {
        chunks(&s.bytes)
            .iter()
            .any(|c| &c.kind == b"IDAT" && c.data_len > 6)
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // zlib ストリームの末尾 4 バイトが Adler-32。ここだけ壊す。
        // 画素データは無傷、伸長も最後まで通る。検査だけ落ちる。
        let cs = chunks(&s.bytes);
        let last = cs
            .iter()
            .rev()
            .find(|c| &c.kind == b"IDAT" && c.data_len > 6)
            .ok_or_else(|| anyhow::anyhow!("十分長い IDAT 無し"))?;
        let mut out = s.bytes.to_vec();
        let end = last.data_off + last.data_len;
        let mut v = [0u8; 4];
        v.copy_from_slice(&out[end - 4..end]);
        let old = u32::from_be_bytes(v);
        out[end - 4..end]
            .copy_from_slice(&old.wrapping_add(rng.gen_range(1..0x10000)).to_be_bytes());

        // CRC は正しいままなので、Adler だけが原因になる。
        let crc = crc32(&out[last.data_off - 4..end]);
        out[last.crc_off..last.crc_off + 4].copy_from_slice(&crc.to_be_bytes());
        Ok(vec![Variant {
            family: Family::Checksum,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::RejectServerError,
            note: "Adler-32 のみ改変しチャンク CRC は正しく再計算。原因を 1 点に絞れる",
        }])
    }
}

#[derive(Debug)]
pub struct JpegRstStrip;

impl Corruptor for JpegRstStrip {
    fn name(&self) -> &'static str {
        "checksum.jpeg_rst_strip"
    }
    fn family(&self) -> Family {
        Family::Checksum
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg]
    }

    fn applies(&self, s: &Sample) -> bool {
        s.bytes
            .windows(2)
            .any(|w| w[0] == 0xFF && (0xD0..=0xD7).contains(&w[1]))
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // 再開マーカーを全部抜く。RST はマーカーなので stuffing 不要。
        // 途中で切れた時に復帰できなくなるが、完走はする。
        let mut out = Vec::with_capacity(s.bytes.len());
        let mut i = 0usize;
        let mut n = 0usize;
        while i < s.bytes.len() {
            if i + 1 < s.bytes.len()
                && s.bytes[i] == 0xFF
                && (0xD0..=0xD7).contains(&s.bytes[i + 1])
            {
                i += 2;
                n += 1;
                continue;
            }
            out.push(s.bytes[i]);
            i += 1;
        }
        if n == 0 {
            bail!("RST 無し");
        }
        Ok(vec![Variant {
            family: Family::Checksum,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::AcceptedCorrupt,
            note: "RST markers removed; recovery points disappear but decoding still completes",
        }])
    }
}

#[derive(Debug)]
pub struct GifLzwMinLie;

impl Corruptor for GifLzwMinLie {
    fn name(&self) -> &'static str {
        "checksum.gif_lzw_min_lie"
    }
    fn family(&self) -> Family {
        Family::Checksum
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Gif]
    }

    fn applies(&self, s: &Sample) -> bool {
        s.bytes.iter().any(|&b| b == 0x2C)
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let sep = s
            .bytes
            .iter()
            .position(|&b| b == 0x2C)
            .ok_or_else(|| anyhow::anyhow!("画像分離子無し"))?;
        let at = sep + 10; // 記述子 10 バイトの直後が LZW 最小コード長
        if at >= s.bytes.len() {
            bail!("LZW 最小コード長が範囲外");
        }
        let mut out = s.bytes.to_vec();
        // 仕様上の上限は 8。11 を入れると実装ごとに挙動が割れる。
        out[at] = 0x0B;
        Ok(vec![Variant {
            family: Family::Checksum,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::RejectServerError,
            note: "LZW 最小コード長を仕様外の 11 に。実装ごとに落ち方が変わる",
        }])
    }
}
