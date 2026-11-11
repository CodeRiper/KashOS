//! AVI container + Motion-JPEG video (each frame is a baseline JPEG). Index comes from `idx1`, or from walking `movi` when there is none.
//! Audio streams are described (codec, channels, rate) but not decoded — audio output belongs to the kernel's sound driver.
//! OpenDML (>1 GB `AVIX`) files and every non-MJPEG codec are refused with `Unsupported`.
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use super::*;

fn le32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
fn le16(b: &[u8], o: usize) -> u32 { u16::from_le_bytes([b[o], b[o + 1]]) as u32 }

pub struct AviMjpeg { r: Box<dyn Reader>, info: VideoInfo, index: Vec<(u64, u32)> }

fn rd(r: &mut dyn Reader, off: u64, n: usize) -> Option<Vec<u8>> {
    let mut v = alloc::vec![0u8; n]; let mut got = 0;
    while got < n { let k = r.read_at(off + got as u64, &mut v[got..]); if k == 0 { return None; } got += k; }
    Some(v)
}

impl AviMjpeg {
    pub fn open(mut r: Box<dyn Reader>) -> Result<AviMjpeg, MediaError> {
        let bad = MediaError::Corrupt("Not a valid AVI file");
        let n0 = 12.min(r.len() as usize);
        let head = rd(&mut *r, 0, n0).ok_or(MediaError::Unreadable)?;
        if head.len() >= 12 && &head[4..8] == b"ftyp" { return Err(MediaError::Unsupported("MP4 / MOV needs a kernel demuxer and codec")); }
        if head.len() >= 4 && head[..4] == [0x1A, 0x45, 0xDF, 0xA3] { return Err(MediaError::Unsupported("Matroska (MKV / WebM) needs a kernel demuxer and codec")); }
        if head.len() < 12 || &head[..4] != b"RIFF" || &head[8..12] != b"AVI " { return Err(bad); }
        let total = r.len();
        let (mut hdrl, mut movi, mut idx1): (Option<Vec<u8>>, Option<(u64, u64)>, Option<Vec<u8>>) = (None, None, None);
        let mut pos = 12u64;
        while pos + 8 <= total {
            let h = rd(&mut *r, pos, 8).ok_or(bad)?; let size = le32(&h, 4) as u64;
            match &h[..4] {
                b"LIST" => {
                    let t = rd(&mut *r, pos + 8, 4).ok_or(bad)?;
                    if &t[..] == b"hdrl" { if size > (1 << 20) { return Err(bad); } hdrl = Some(rd(&mut *r, pos + 12, size as usize - 4).ok_or(bad)?); }
                    else if &t[..] == b"movi" { movi = Some((pos + 8, pos + 8 + size)); }
                }
                b"idx1" => { if size > (16 << 20) { return Err(MediaError::TooLarge); } idx1 = Some(rd(&mut *r, pos + 8, size as usize).ok_or(bad)?); }
                b"RIFF" => return Err(MediaError::Unsupported("OpenDML (AVIX) AVI")),
                _ => {}
            }
            pos += 8 + size + (size & 1);
        }
        let hdrl = hdrl.ok_or(bad)?; let (movi_list, movi_end) = movi.ok_or(bad)?;
        // main header + streams
        let mut us_per_frame = 0u32; let (mut w, mut h) = (0u32, 0u32);
        let mut vstream: Option<usize> = None; let mut codec = String::new(); let mut vfourcc = [0u8; 4];
        let mut audio: Option<AudioInfo> = None;
        let (mut rate, mut scale) = (0u32, 0u32);
        let mut stream = 0usize; let mut cur_type = [0u8; 4];
        let mut p = 0usize;
        // walk chunks and lists inside hdrl
        fn walk(b: &[u8], p: &mut usize, end: usize, f: &mut dyn FnMut(&[u8], &[u8])) {
            while *p + 8 <= end {
                let id = &b[*p..*p + 4]; let sz = le32(b, *p + 4) as usize; let body_end = (*p + 8 + sz).min(end);
                if id == b"LIST" && *p + 12 <= end { f(b"LIST", &b[*p + 8..*p + 12]); let mut q = *p + 12; walk(b, &mut q, body_end, f); f(b"ENDL", &[]); } else { f(id, &b[*p + 8..body_end]); }
                *p = body_end + (sz & 1);
            }
        }
        let end = hdrl.len();
        walk(&hdrl, &mut p, end, &mut |id, body| {
            match id {
                b"avih" if body.len() >= 40 => { us_per_frame = le32(body, 0); w = le32(body, 32); h = le32(body, 36); }
                b"LIST" if body == b"strl" => { cur_type = [0; 4]; }
                b"ENDL" => { if cur_type != [0; 4] { stream += 1; } cur_type = [0; 4]; }
                b"strh" if body.len() >= 28 => { cur_type.copy_from_slice(&body[..4]); if &cur_type == b"vids" && vstream.is_none() { vstream = Some(stream); vfourcc.copy_from_slice(&body[4..8]); scale = le32(body, 20); rate = le32(body, 24); } }
                b"strf" => {
                    if &cur_type == b"vids" && vstream == Some(stream) && body.len() >= 20 { w = le32(body, 4); h = le32(body, 8); let mut c = [0u8; 4]; c.copy_from_slice(&body[16..20]); if c != [0; 4] { vfourcc = c; } }
                    else if &cur_type == b"auds" && audio.is_none() && body.len() >= 16 {
                        let tag = le16(body, 0);
                        let name = match tag { 1 => "PCM", 3 => "PCM float", 0x55 => "MP3", 0xFF | 0x1610 => "AAC", 0x2000 => "AC-3", 0x161 | 0x160 => "WMA", _ => "audio" };
                        audio = Some(AudioInfo { codec: String::from(name), channels: le16(body, 2) as u16, rate: le32(body, 4) });
                    }
                }
                _ => {}
            }
        });
        let vs = vstream.ok_or(MediaError::Unsupported("AVI without a video stream"))?;
        let is_mjpeg = matches!(&vfourcc, b"MJPG" | b"mjpg" | b"AVRn" | b"jpeg" | b"JPEG");
        codec.push_str(&String::from_utf8_lossy(&vfourcc));
        if !is_mjpeg {
            return Err(MediaError::Unsupported(match &vfourcc { b"H264" | b"h264" | b"avc1" | b"X264" | b"x264" => "H.264 video needs a kernel codec", b"XVID" | b"xvid" | b"DIVX" | b"DX50" | b"FMP4" | b"MP4V" | b"mp4v" => "MPEG-4 video needs a kernel codec", b"VP80" | b"VP90" => "VP8/VP9 video needs a kernel codec", _ => "This video codec needs a kernel codec" }));
        }
        let tag = format!("{:02}", vs); let tag = tag.as_bytes();
        // index
        let mut index: Vec<(u64, u32)> = Vec::new();
        let movi_data = movi_list + 4;   // first chunk follows the 'movi' fourcc
        let is_video = |id: &[u8]| -> bool { id.len() == 4 && &id[..2] == tag && (&id[2..4] == b"dc" || &id[2..4] == b"db") };
        if let Some(ix) = &idx1 {
            let n = ix.len() / 16;
            // offsets are relative to the 'movi' fourcc in nearly all files, absolute in a few: probe the first video entry
            let mut base = movi_list;
            if let Some(i) = (0..n).find(|i| is_video(&ix[i * 16..i * 16 + 4])) {
                let off = le32(ix, i * 16 + 8) as u64;
                let mut ok = |b: u64| rd(&mut *r, b + off, 4).map_or(false, |h| h[..] == ix[i * 16..i * 16 + 4]);
                if !ok(movi_list) && ok(0) { base = 0; }
            }
            for i in 0..n { let e = &ix[i * 16..i * 16 + 16]; if is_video(&e[..4]) { index.push((base + le32(e, 8) as u64 + 8, le32(e, 12))); } }
        }
        if index.is_empty() {
            let mut q = movi_data;
            while q + 8 <= movi_end.min(total) {
                let hd = rd(&mut *r, q, 8).ok_or(bad)?; let sz = le32(&hd, 4) as u64;
                if &hd[..4] == b"LIST" { q += 12; continue; }
                if is_video(&hd[..4]) { index.push((q + 8, sz as u32)); }
                q += 8 + sz + (sz & 1);
            }
        }
        if index.is_empty() { return Err(MediaError::Corrupt("AVI has no video frames")); }
        let fps = if rate > 0 && scale > 0 { rate as f32 / scale as f32 } else if us_per_frame > 0 { 1_000_000.0 / us_per_frame as f32 } else { 25.0 };
        let frames = index.len() as u32;
        let info = VideoInfo { w, h, frames, fps, duration_ms: (frames as f32 * 1000.0 / fps) as u32, codec: String::from("Motion JPEG"), audio };
        Ok(AviMjpeg { r, info, index })
    }
}

impl VideoSource for AviMjpeg {
    fn info(&self) -> &VideoInfo { &self.info }
    fn decode(&mut self, idx: u32, max_dim: u32) -> Result<Picture, MediaError> {
        let (off, len) = *self.index.get(idx as usize).ok_or(MediaError::Corrupt("Frame out of range"))?;
        if len == 0 { return Err(MediaError::Corrupt("Dropped frame")); }
        let b = rd(&mut *self.r, off, len as usize).ok_or(MediaError::Unreadable)?;
        let o = DecodeOpts { max_dim, max_bytes: 64 << 20, max_frames: 1 };
        let mut p = jpeg::decode(&b, &o)?; p.format = "MJPEG"; Ok(p)
    }
}
