//! Photo and video decoding for the viewer apps — written for `no_std + alloc`, with explicit memory budgets.
//!
//! What is built in: PNG (all colour types and bit depths, Adam7), baseline JPEG (Huffman, 8-bit, grey/YCbCr, any common
//! sampling, restart markers, EXIF orientation), BMP (1–32 bpp, uncompressed / bitfields), GIF (animated, interlaced,
//! transparency) and MJPEG-in-AVI video. Everything else (progressive JPEG, WebP, HEIC, H.264/VP9/AV1, audio) is *not* decoded
//! here: it is refused with a clear [`MediaError::Unsupported`] and the kernel can plug a codec in through [`MediaBackend`].
//!
//! Large images are never held at full size: decoders push finished rows through a [`Scaler`] that box-filters down to
//! `DecodeOpts::max_dim`, so a 12-megapixel JPEG costs a few MB of RAM, not 48.
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

pub mod inflate;
pub mod png;
pub mod jpeg;
pub mod bmp;
pub mod gif;
pub mod avi;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MediaError {
    /// A valid file this build cannot decode (the text says what is missing).
    Unsupported(&'static str),
    /// Not a valid / complete file.
    Corrupt(&'static str),
    /// Decoding would exceed the memory budget.
    TooLarge,
    /// The kernel could not read the file.
    Unreadable,
}
impl MediaError {
    pub fn text(&self) -> &'static str {
        match self { MediaError::Unsupported(s) | MediaError::Corrupt(s) => s, MediaError::TooLarge => "Too large to open with the current memory budget", MediaError::Unreadable => "The file could not be read" }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DecodeOpts {
    /// longest side of the decoded picture; bigger images are box-filtered down by an integer factor
    pub max_dim: u32,
    /// refuse to allocate more than this for intermediate buffers
    pub max_bytes: usize,
    /// animated GIFs: stop after this many frames
    pub max_frames: usize,
}
impl DecodeOpts { pub const fn thumb() -> DecodeOpts { DecodeOpts { max_dim: 256, max_bytes: 64 << 20, max_frames: 1 } } pub const fn view() -> DecodeOpts { DecodeOpts { max_dim: 2048, max_bytes: 96 << 20, max_frames: 120 } } }

/// One decoded frame: `0xAARRGGBB`, straight (non-premultiplied) alpha.
#[derive(Clone, Debug)]
pub struct Frame { pub px: Vec<u32>, pub delay_ms: u32 }

#[derive(Clone, Debug)]
pub struct Picture {
    pub w: u32,
    pub h: u32,
    /// size of the file's picture before any downscale
    pub src_w: u32,
    pub src_h: u32,
    pub frames: Vec<Frame>,
    /// EXIF orientation 1..=8 (1 = upright)
    pub orientation: u8,
    pub format: &'static str,
    pub has_alpha: bool,
}
impl Picture { pub fn animated(&self) -> bool { self.frames.len() > 1 } pub fn scaled(&self) -> bool { self.w != self.src_w || self.h != self.src_h } }

/// Which format a file is, from its first bytes.
pub fn sniff(b: &[u8]) -> Option<&'static str> {
    if b.len() >= 8 && b[..8] == [0x89, b'P', b'N', b'G', 13, 10, 26, 10] { Some("PNG") }
    else if b.len() >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF { Some("JPEG") }
    else if b.len() >= 2 && &b[..2] == b"BM" { Some("BMP") }
    else if b.len() >= 6 && (&b[..6] == b"GIF87a" || &b[..6] == b"GIF89a") { Some("GIF") }
    else if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" { Some("WebP") }
    else if b.len() >= 12 && &b[4..8] == b"ftyp" { Some("HEIF/AVIF") }
    else { None }
}

/// Decode an image file held in memory with the built-in decoders.
pub fn decode_image(bytes: &[u8], o: &DecodeOpts) -> Result<Picture, MediaError> {
    match sniff(bytes) {
        Some("PNG") => png::decode(bytes, o),
        Some("JPEG") => jpeg::decode(bytes, o),
        Some("BMP") => bmp::decode(bytes, o),
        Some("GIF") => gif::decode(bytes, o),
        Some("WebP") => Err(MediaError::Unsupported("WebP needs a kernel codec")),
        Some(_) => Err(MediaError::Unsupported("HEIF / AVIF needs a kernel codec")),
        None => Err(MediaError::Corrupt("Not a recognised image file")),
    }
}

/// Streaming box-filter downscaler: rows go in at source size, a smaller picture comes out. Alpha-weighted.
pub struct Scaler { pub sw: u32, pub sh: u32, pub f: u32, pub ow: u32, pub oh: u32, acc: Vec<u32>, in_rows: u32, y: u32, pub out: Vec<u32>, alpha: bool }
impl Scaler {
    pub fn new(sw: u32, sh: u32, max_dim: u32) -> Scaler {
        let m = sw.max(sh).max(1);
        let f = ((m + max_dim.max(1) - 1) / max_dim.max(1)).max(1);
        let (ow, oh) = ((sw + f - 1) / f, (sh + f - 1) / f);
        Scaler { sw, sh, f, ow, oh, acc: if f > 1 { alloc::vec![0; ow as usize * 4] } else { Vec::new() }, in_rows: 0, y: 0, out: Vec::with_capacity(ow as usize * oh as usize), alpha: false }
    }
    pub fn has_alpha(&self) -> bool { self.alpha }
    /// Push one source row (`sw` pixels, `0xAARRGGBB`).
    pub fn push_row(&mut self, row: &[u32]) {
        if self.y >= self.oh { return; }
        if self.f == 1 {
            for &p in &row[..self.sw as usize] { if p >> 24 != 255 { self.alpha = true; } }
            self.out.extend_from_slice(&row[..self.sw as usize]); self.y += 1; return;
        }
        let f = self.f as usize;
        for (x, &p) in row[..self.sw as usize].iter().enumerate() {
            let a = p >> 24; if a != 255 { self.alpha = true; }
            let o = (x / f) * 4;
            self.acc[o] += a; self.acc[o + 1] += ((p >> 16) & 255) * a; self.acc[o + 2] += ((p >> 8) & 255) * a; self.acc[o + 3] += (p & 255) * a;
        }
        self.in_rows += 1;
        let last = self.in_rows == self.f || self.y * self.f + self.in_rows >= self.sh;
        if last { self.flush(); }
    }
    fn flush(&mut self) {
        let f = self.f;
        for ox in 0..self.ow as usize {
            let a_sum = self.acc[ox * 4];
            let cols = (self.sw - ox as u32 * f).min(f); let rows = self.in_rows;
            let n = (cols * rows).max(1);
            let px = if a_sum == 0 { 0 } else {
                let r = self.acc[ox * 4 + 1] / a_sum; let g = self.acc[ox * 4 + 2] / a_sum; let b = self.acc[ox * 4 + 3] / a_sum;
                ((a_sum / n).min(255) << 24) | (r.min(255) << 16) | (g.min(255) << 8) | b.min(255)
            };
            self.out.push(px);
        }
        for v in self.acc.iter_mut() { *v = 0; }
        self.in_rows = 0; self.y += 1;
    }
    /// Pad (if the source ended early) and hand back the picture.
    pub fn finish(mut self) -> (Vec<u32>, u32, u32, bool) {
        if self.f > 1 && self.in_rows > 0 && self.y < self.oh { self.flush(); }
        let want = self.ow as usize * self.oh as usize;
        while self.out.len() < want { self.out.push(0xFF000000); }
        (self.out, self.ow, self.oh, self.alpha)
    }
}

/// Seekable byte source (a file in the kernel's VFS).
pub trait Reader {
    fn len(&self) -> u64;
    /// Read up to `buf.len()` bytes at `off`; returns the count (0 = end / error).
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> usize;
}
/// A `Reader` over a byte slice (tests, small files already in memory).
pub struct MemReader(pub Vec<u8>);
impl Reader for MemReader {
    fn len(&self) -> u64 { self.0.len() as u64 }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> usize { let o = off as usize; if o >= self.0.len() { return 0; } let n = buf.len().min(self.0.len() - o); buf[..n].copy_from_slice(&self.0[o..o + n]); n }
}
pub fn read_all(r: &mut dyn Reader, max: usize) -> Result<Vec<u8>, MediaError> {
    let n = r.len() as usize;
    if n > max { return Err(MediaError::TooLarge); }
    let mut v = alloc::vec![0u8; n];
    let mut got = 0;
    while got < n { let k = r.read_at(got as u64, &mut v[got..]); if k == 0 { return Err(MediaError::Unreadable); } got += k; }
    Ok(v)
}

#[derive(Clone, Debug)]
pub struct AudioInfo { pub codec: String, pub channels: u16, pub rate: u32 }
#[derive(Clone, Debug)]
pub struct VideoInfo { pub w: u32, pub h: u32, pub frames: u32, pub fps: f32, pub duration_ms: u32, pub codec: String, pub audio: Option<AudioInfo> }

/// A decodable video. `decode` returns frame `idx` (0-based) as `0xAARRGGBB`, at most `max_dim` on the long side.
pub trait VideoSource {
    fn info(&self) -> &VideoInfo;
    fn decode(&mut self, idx: u32, max_dim: u32) -> Result<Picture, MediaError>;
}

/// What the kernel provides to the viewers. Every method has a default so a backend only supplies what it has.
pub trait MediaBackend {
    fn name(&self) -> &str { "none" }
    /// Open a file from the kernel's VFS (`path` is the Files path, e.g. `Pictures/desk-setup.jpg`). `None` = no such readable file.
    fn open(&mut self, path: &str) -> Option<Box<dyn Reader>>;
    /// Optional image codec (progressive JPEG, WebP, HEIC…). `None` = "not mine", the built-in decoders try next.
    fn decode_image(&mut self, _path: &str, _bytes: &[u8], _o: &DecodeOpts) -> Option<Result<Picture, MediaError>> { None }
    /// Optional video codec (H.264, VP9, AV1…). `None` = "not mine", the built-in MJPEG-AVI reader tries next.
    fn open_video(&mut self, _path: &str, _r: &mut dyn Reader) -> Option<Result<Box<dyn VideoSource>, MediaError>> { None }
}

/// Default backend: no files (the viewers fall back to clearly-labelled demo content).
#[derive(Default)]
pub struct NoMedia;
impl MediaBackend for NoMedia { fn open(&mut self, _path: &str) -> Option<Box<dyn Reader>> { None } }

/// Shared handle (`SysState` is `Clone + Debug`).
#[derive(Clone)]
pub struct MediaHandle(Rc<RefCell<Box<dyn MediaBackend>>>);
impl core::fmt::Debug for MediaHandle { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "MediaHandle({})", self.0.borrow().name()) } }
impl MediaHandle {
    pub fn new(b: Box<dyn MediaBackend>) -> MediaHandle { MediaHandle(Rc::new(RefCell::new(b))) }
    pub fn none() -> MediaHandle { MediaHandle::new(Box::new(NoMedia)) }
    pub fn set(&self, b: Box<dyn MediaBackend>) { *self.0.borrow_mut() = b; }
    pub fn name(&self) -> String { String::from(self.0.borrow().name()) }
    /// Is a real backend attached (otherwise the viewers show clearly-labelled demo content)?
    pub fn attached(&self) -> bool { self.0.borrow().name() != "none" }
    pub fn open(&self, path: &str) -> Option<Box<dyn Reader>> { self.0.borrow_mut().open(path) }
    /// Read + decode a picture: kernel codec first, then the built-in decoders. `Err(Unreadable)` when there is no such file.
    pub fn load_picture(&self, path: &str, o: &DecodeOpts) -> Result<Picture, MediaError> {
        let mut b = self.0.borrow_mut();
        let mut r = b.open(path).ok_or(MediaError::Unreadable)?;
        let bytes = read_all(&mut *r, o.max_bytes)?;
        if let Some(res) = b.decode_image(path, &bytes, o) { return res; }
        decode_image(&bytes, o)
    }
    pub fn load_video(&self, path: &str) -> Result<Box<dyn VideoSource>, MediaError> {
        let mut b = self.0.borrow_mut();
        let mut r = b.open(path).ok_or(MediaError::Unreadable)?;
        if let Some(res) = b.open_video(path, &mut *r) { return res; }
        Ok(Box::new(avi::AviMjpeg::open(r)?))
    }
}

#[inline] pub(crate) fn argb(a: u8, r: u8, g: u8, b: u8) -> u32 { ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32 }

#[cfg(test)]
mod tests;
