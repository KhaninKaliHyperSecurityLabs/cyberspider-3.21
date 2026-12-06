// media/sprite.rs
//! サムネイル・プレビュー攻撃。author: khaninkali
//!
//! 本体とプレビューで別の経路を通る前提を突く。
//! 全画面表示は原寸、ギャラリーは縮小。縮小側だけが嘘を信じる。
//!
//! だからここは Expect::PreviewDrift。落ちなくていい。
//! 「原寸とプレビューで縦横比が違う」だけで発見になる。

use anyhow::{bail, Result};
use rand::rngs::SmallRng;
use rand::Rng;

use super::corrupt::{crc32, in_bounds, magic_intact, Corruptor, Expect, Family, Variant};
use super::sample::{MediaKind, Sample};

#[derive(Debug)]
pub struct ExifOrientationLie;

impl Corruptor for ExifOrientationLie {
    fn name(&self) -> &'static str {
        "sprite.exif_orientation"
    }
    fn family(&self) -> Family {
        Family::Sprite
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg]
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // orientation 8 = 270 度回転。実画素はそのまま。
        // EXIF を尊重する縮小器だけが回す。CSS 側が補正すると二重回転。
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"MM\x00\x2A\x00\x00\x00\x08");
        tiff.extend_from_slice(&1u16.to_be_bytes()); // エントリ 1 件
        tiff.extend_from_slice(&0x0112u16.to_be_bytes()); // Orientation
        tiff.extend_from_slice(&3u16.to_be_bytes()); // SHORT
        tiff.extend_from_slice(&1u32.to_be_bytes());
        let v: u16 = rng.gen_range(1..=8);
        tiff.extend_from_slice(&[0, v as u8, 0, 0]);
        tiff.extend_from_slice(&0u32.to_be_bytes()); // 次 IFD 無し

        let mut payload = b"Exif\x00\x00".to_vec();
        payload.extend_from_slice(&tiff);
        if payload.len() > 65533 {
            bail!("APP1 長すぎ");
        }
        let mut seg = Vec::with_capacity(payload.len() + 4);
        seg.extend_from_slice(&[0xFF, 0xE1]);
        seg.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        seg.extend_from_slice(&payload);

        let mut out = Vec::with_capacity(s.bytes.len() + seg.len());
        out.extend_from_slice(&s.bytes[..2]);
        out.extend_from_slice(&seg);
        out.extend_from_slice(&s.bytes[2..]);
        if !magic_intact(MediaKind::Jpeg, &out) {
            bail!("SOI 消失");
        }
        Ok(vec![Variant {
            family: Family::Sprite,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::PreviewDrift,
            note: "Orientation injected; only the thumbnailer rotates, CSS correction doubles it",
        }])
    }
}

#[derive(Debug)]
pub struct AspectLie;

impl Corruptor for AspectLie {
    fn name(&self) -> &'static str {
        "sprite.aspect_lie"
    }
    fn family(&self) -> Family {
        Family::Sprite
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Png]
    }

    fn applies(&self, s: &Sample) -> bool {
        s.bytes.len() >= 33 && &s.bytes[12..16] == b"IHDR"
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // 幅と高さだけ 1:1 に寄せる。IDAT は元の比率のまま。
        // 縮小器は宣言比で切り出すので、プレビューが引き伸ばされる。
        let mut out = s.bytes.to_vec();
        let side = rng.gen_range(64..=1024u32);
        out[16..20].copy_from_slice(&side.to_be_bytes());
        out[20..24].copy_from_slice(&side.to_be_bytes());
        let crc = crc32(&out[12..29]);
        out[29..33].copy_from_slice(&crc.to_be_bytes());
        if !magic_intact(MediaKind::Png, &out) {
            bail!("署名消失");
        }
        Ok(vec![Variant {
            family: Family::Sprite,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::PreviewDrift,
            note: "IHDR faked to a square; IDAT keeps the original ratio",
        }])
    }
}

#[derive(Debug)]
pub struct GifFrameFlood;

impl Corruptor for GifFrameFlood {
    fn name(&self) -> &'static str {
        "sprite.gif_frame_flood"
    }
    fn family(&self) -> Family {
        Family::Sprite
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Gif]
    }

    fn applies(&self, s: &Sample) -> bool {
        // 1 フレームだけの GIF に限る。多フレームだと切り出しが曖昧になる。
        s.bytes.iter().filter(|&&b| b == 0x2C).count() == 1
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let sep = s
            .bytes
            .iter()
            .position(|&b| b == 0x2C)
            .ok_or_else(|| anyhow::anyhow!("分離子無し"))?;
        // 記述子 10 バイト → LZW 最小長 1 → サブブロック列 → 0x00 終端
        let mut i = sep + 11;
        if i >= s.bytes.len() {
            bail!("LZW 位置が範囲外");
        }
        loop {
            if i >= s.bytes.len() {
                bail!("サブブロック終端に届かない");
            }
            let n = s.bytes[i] as usize;
            i += 1;
            if n == 0 {
                break;
            }
            if !in_bounds(&s.bytes, i, n) {
                bail!("サブブロックが範囲外");
            }
            i += n;
        }
        let end = i; // 終端 0x00 の直後
        let block = &s.bytes[sep..end];

        // 同じブロックを複製する。データは増えるが画素は同一。
        let times = rng.gen_range(64..=512usize);
        let mut out = Vec::with_capacity(s.bytes.len() + block.len() * times);
        out.extend_from_slice(&s.bytes[..end]);
        for _ in 0..times {
            out.extend_from_slice(block);
        }
        out.extend_from_slice(&s.bytes[end..]);
        Ok(vec![Variant {
            family: Family::Sprite,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::Stall,
            note: "Same frame duplicated many times; thumbnailer decodes all before picking one",
        }])
    }
}
