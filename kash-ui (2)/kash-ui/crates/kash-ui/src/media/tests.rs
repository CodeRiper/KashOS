extern crate std;
use std::eprintln;
use super::*;
use alloc::vec::Vec;

macro_rules! fx { ($n:expr) => { include_bytes!(concat!("../../testdata/", $n)) as &[u8] }; }
fn ref_of(b: &[u8], frame: usize, w: usize, h: usize) -> &[u8] { &b[frame * w * h * 4..(frame + 1) * w * h * 4] }

/// (mean abs error, max abs error) over RGB(A) channels between a decoded frame and a Pillow reference
fn diff(p: &Picture, frame: usize, reference: &[u8], alpha: bool) -> (f32, i32) {
    let r = ref_of(reference, frame, p.w as usize, p.h as usize);
    let (mut sum, mut mx, mut n) = (0i64, 0i32, 0i64);
    for (i, px) in p.frames[frame].px.iter().enumerate() {
        let got = [(px >> 16) as u8, (px >> 8) as u8, *px as u8, (px >> 24) as u8];
        for c in 0..if alpha { 4 } else { 3 } {
            // fully transparent pixels: colour is irrelevant
            if c < 3 && alpha && got[3] == 0 && r[i * 4 + 3] == 0 { continue; }
            let e = (got[c] as i32 - r[i * 4 + c] as i32).abs(); sum += e as i64; mx = mx.max(e); n += 1;
        }
    }
    (sum as f32 / n.max(1) as f32, mx)
}
fn dec(b: &[u8]) -> Picture { decode_image(b, &DecodeOpts::view()).expect("decodes") }

#[test] fn png_rgb_exact() { let p = dec(fx!("rgb.png")); assert_eq!((p.w, p.h, p.format), (48, 32, "PNG")); assert_eq!(diff(&p, 0, fx!("ref_rgb.png.rgba"), true), (0.0, 0)); assert!(!p.has_alpha); }
#[test] fn png_rgba_exact() { let p = dec(fx!("rgba.png")); assert_eq!(diff(&p, 0, fx!("ref_rgba.png.rgba"), true), (0.0, 0)); assert!(p.has_alpha); }
#[test] fn png_palette_with_trns() { let p = dec(fx!("pal.png")); assert_eq!(diff(&p, 0, fx!("ref_pal.png.rgba"), true), (0.0, 0)); assert!(p.has_alpha); }
#[test] fn png_16_bit_grey() { let p = dec(fx!("gray16.png")); assert_eq!(diff(&p, 0, fx!("ref_gray16.png.rgba"), true), (0.0, 0)); }
#[test] fn png_interlaced_adam7() { let p = dec(fx!("interlaced.png")); assert_eq!(diff(&p, 0, fx!("ref_interlaced.png.rgba"), true), (0.0, 0)); }
#[test] fn png_1_bit_and_8_bit_grey() { assert_eq!(diff(&dec(fx!("gray1.png")), 0, fx!("ref_gray1.png.rgba"), true), (0.0, 0)); assert_eq!(diff(&dec(fx!("gray.png")), 0, fx!("ref_gray.png.rgba"), true), (0.0, 0)); }

#[test] fn jpeg_444_matches_libjpeg() { let p = dec(fx!("444.jpg")); assert_eq!((p.w, p.h), (48, 32)); let (m, x) = diff(&p, 0, fx!("ref_444.jpg.rgba"), false); eprintln!("444 mean {} max {}", m, x); assert!(m < 1.6 && x <= 8, "mean {} max {}", m, x); }
#[test] fn jpeg_420_and_422() { for (f, r) in [(fx!("420.jpg"), fx!("ref_420.jpg.rgba")), (fx!("422.jpg"), fx!("ref_422.jpg.rgba"))] { let (m, x) = diff(&dec(f), 0, r, false); eprintln!("420/422 mean {} max {}", m, x); assert!(m < 3.0 && x <= 24, "mean {} max {}", m, x); } }
#[test] fn jpeg_grey() { let (m, x) = diff(&dec(fx!("gray.jpg")), 0, fx!("ref_gray.jpg.rgba"), false); assert!(m < 1.2 && x <= 6, "mean {} max {}", m, x); }
#[test] fn jpeg_restart_markers() { let p = dec(fx!("restart.jpg")); let (m, x) = diff(&p, 0, fx!("ref_restart.jpg.rgba"), false); assert!(m < 3.0 && x <= 24, "mean {} max {}", m, x); }
#[test] fn jpeg_exif_orientation_is_read() { assert_eq!(dec(fx!("orient6.jpg")).orientation, 6); assert_eq!(dec(fx!("420.jpg")).orientation, 1); }
#[test] fn jpeg_progressive_is_refused_clearly() { match decode_image(fx!("prog.jpg"), &DecodeOpts::view()) { Err(MediaError::Unsupported(s)) => assert!(s.contains("Progressive")), o => panic!("{:?}", o.map(|p| p.w)) } }
#[test] fn jpeg_size_from_headers() { assert_eq!(jpeg::size(fx!("420.jpg")), Some((48, 32))); }

#[test] fn bmp_24_and_palette_exact() { assert_eq!(diff(&dec(fx!("rgb.bmp")), 0, fx!("ref_rgb.bmp.rgba"), false), (0.0, 0)); assert_eq!(diff(&dec(fx!("pal8.bmp")), 0, fx!("ref_pal8.bmp.rgba"), false), (0.0, 0)); }
#[test] fn bmp_32_bit_decodes() { let p = dec(fx!("rgba.bmp")); assert_eq!((p.w, p.h), (48, 32)); }

#[test]
fn gif_animation_frames_and_delays() {
    let p = dec(fx!("anim.gif"));
    assert_eq!((p.w, p.h, p.frames.len()), (48, 32, 3));
    assert_eq!(p.frames.iter().map(|f| f.delay_ms).collect::<Vec<_>>(), [80, 120, 160]);
    for i in 0..3 { assert_eq!(diff(&p, i, fx!("ref_anim.gif.rgba"), false), (0.0, 0), "frame {}", i); }
}
#[test] fn gif_interlaced() { assert_eq!(diff(&dec(fx!("interlaced.gif")), 0, fx!("ref_interlaced.gif.rgba"), false), (0.0, 0)); }
#[test] fn gif_frame_cap_is_honoured() { let o = DecodeOpts { max_frames: 1, ..DecodeOpts::view() }; assert_eq!(decode_image(fx!("anim.gif"), &o).unwrap().frames.len(), 1); }

#[test]
fn downscale_keeps_aspect_and_average_colour() {
    let o = DecodeOpts { max_dim: 16, ..DecodeOpts::view() };
    let p = decode_image(fx!("rgb.png"), &o).unwrap();
    assert_eq!((p.w, p.h, p.src_w, p.src_h), (16, 11, 48, 32)); assert!(p.scaled());
    // a 3×3 box of the gradient: the top-left output pixel is close to the source mean there
    let c = p.frames[0].px[0]; assert!(((c >> 16) & 255) < 12, "{:x}", c);
    let j = decode_image(fx!("420.jpg"), &o).unwrap(); assert_eq!((j.w, j.h), (16, 11));
    let g = decode_image(fx!("anim.gif"), &DecodeOpts { max_dim: 24, ..DecodeOpts::view() }).unwrap(); assert_eq!((g.w, g.h, g.frames.len()), (24, 16, 3));
}

#[test]
fn unknown_and_unsupported_formats_are_named() {
    assert!(matches!(decode_image(b"hello world, definitely not an image", &DecodeOpts::view()), Err(MediaError::Corrupt(_))));
    let mut webp = b"RIFF\0\0\0\0WEBPVP8 ".to_vec(); webp.resize(64, 0);
    assert!(matches!(decode_image(&webp, &DecodeOpts::view()), Err(MediaError::Unsupported(s)) if s.contains("WebP")));
}

#[test]
fn memory_budget_is_enforced() {
    let tiny = DecodeOpts { max_dim: 4096, max_bytes: 1000, max_frames: 1 };
    assert_eq!(decode_image(fx!("rgb.bmp"), &tiny).err(), Some(MediaError::TooLarge));
    assert_eq!(decode_image(fx!("rgb.png"), &tiny).err(), Some(MediaError::TooLarge));
}

#[test]
fn avi_mjpeg_opens_seeks_and_decodes() {
    let mut v = avi::AviMjpeg::open(Box::new(MemReader(fx!("tiny.avi").to_vec()))).expect("opens");
    let i = v.info().clone();
    assert_eq!((i.w, i.h, i.frames), (64, 48, 12)); assert!((i.fps - 10.0).abs() < 0.01); assert!((i.duration_ms as i32 - 1200).abs() <= 10);
    let a = i.audio.expect("audio track described"); assert_eq!((a.codec.as_str(), a.channels, a.rate), ("PCM", 1, 8000));
    let (f0, f11) = (v.decode(0, 256).unwrap(), v.decode(11, 256).unwrap());
    assert_eq!((f0.w, f0.h), (64, 48));
    assert_ne!(f0.frames[0].px, f11.frames[0].px, "testsrc changes from frame to frame");
    let colours: alloc::collections::BTreeSet<u32> = f0.frames[0].px.iter().copied().collect(); assert!(colours.len() > 30, "frame has real content");
    assert!(v.decode(12, 256).is_err());
}
#[test]
fn avi_other_containers_and_codecs_are_refused_by_name() {
    let mut mp4 = alloc::vec![0, 0, 0, 24]; mp4.extend_from_slice(b"ftypisom"); mp4.resize(64, 0);
    assert!(matches!(avi::AviMjpeg::open(Box::new(MemReader(mp4))).err(), Some(MediaError::Unsupported(s)) if s.contains("MP4")));
    let mkv = alloc::vec![0x1A, 0x45, 0xDF, 0xA3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(matches!(avi::AviMjpeg::open(Box::new(MemReader(mkv))).err(), Some(MediaError::Unsupported(s)) if s.contains("Matroska")));
    assert!(matches!(avi::AviMjpeg::open(Box::new(MemReader(b"RIFF\0\0\0\0WAVEfmt ".to_vec()))).err(), Some(MediaError::Corrupt(_))));
}

#[test]
fn corrupted_and_truncated_files_never_panic() {
    let files: [&[u8]; 9] = [fx!("rgb.png"), fx!("interlaced.png"), fx!("pal.png"), fx!("420.jpg"), fx!("gray.jpg"), fx!("rgb.bmp"), fx!("pal8.bmp"), fx!("anim.gif"), fx!("interlaced.gif")];
    let o = DecodeOpts { max_dim: 64, max_bytes: 1 << 20, max_frames: 4 };
    let mut x = 0x9E3779B9u32;
    let mut rnd = move || { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x };
    for f in files {
        for cut in [0usize, 1, 7, 12, 20, f.len() / 3, f.len() / 2, f.len() - 1] { let _ = decode_image(&f[..cut.min(f.len())], &o); }
        for _ in 0..400 {
            let mut m = f.to_vec();
            for _ in 0..1 + rnd() % 4 { let i = (rnd() as usize) % m.len(); m[i] = rnd() as u8; }
            let _ = decode_image(&m, &o);
        }
    }
    let avi = fx!("tiny.avi");
    for _ in 0..300 {
        let mut m = avi.to_vec();
        for _ in 0..1 + rnd() % 6 { let i = (rnd() as usize) % m.len(); m[i] = rnd() as u8; }
        if let Ok(mut v) = avi::AviMjpeg::open(Box::new(MemReader(m))) { for k in 0..v.info().frames.min(3) { let _ = v.decode(k, 64); } }
    }
}

#[test]
fn backend_handle_prefers_kernel_codec_then_builtin() {
    struct B; struct R(Vec<u8>);
    impl Reader for R { fn len(&self) -> u64 { self.0.len() as u64 } fn read_at(&mut self, o: u64, b: &mut [u8]) -> usize { MemReader(self.0.clone()).read_at(o, b) } }
    impl MediaBackend for B {
        fn open(&mut self, p: &str) -> Option<Box<dyn Reader>> { match p { "a.png" => Some(Box::new(R(fx!("rgb.png").to_vec()))), "b.webp" => Some(Box::new(R(alloc::vec![1, 2, 3]))), _ => None } }
        fn decode_image(&mut self, p: &str, _b: &[u8], _o: &DecodeOpts) -> Option<Result<Picture, MediaError>> { if p.ends_with(".webp") { Some(Ok(Picture { w: 1, h: 1, src_w: 1, src_h: 1, frames: alloc::vec![Frame { px: alloc::vec![0xFF112233], delay_ms: 0 }], orientation: 1, format: "WebP", has_alpha: false })) } else { None } }
    }
    let h = MediaHandle::new(Box::new(B));
    assert_eq!(h.load_picture("a.png", &DecodeOpts::view()).unwrap().format, "PNG");
    assert_eq!(h.load_picture("b.webp", &DecodeOpts::view()).unwrap().format, "WebP");
    assert_eq!(h.load_picture("nope.png", &DecodeOpts::view()).err(), Some(MediaError::Unreadable));
    assert_eq!(MediaHandle::none().load_picture("a.png", &DecodeOpts::view()).err(), Some(MediaError::Unreadable));
}

#[test]
fn jpeg_dc_only_thumbnail_matches_full_decode_average() {
    let full = dec(fx!("444.jpg"));
    let mean = |p: &Picture| { let mut s = [0u64; 3]; for px in &p.frames[0].px { s[0] += ((px >> 16) & 255) as u64; s[1] += ((px >> 8) & 255) as u64; s[2] += (px & 255) as u64; } let n = p.frames[0].px.len() as u64; [s[0] / n, s[1] / n, s[2] / n] };
    let t = decode_image(fx!("444.jpg"), &DecodeOpts { max_dim: 4, ..DecodeOpts::view() }).unwrap();
    assert!(t.w <= 4 && t.h <= 4 && t.w >= 2, "{}x{}", t.w, t.h); assert_eq!((t.src_w, t.src_h), (48, 32));
    let (a, b) = (mean(&full), mean(&t));
    for c in 0..3 { assert!((a[c] as i64 - b[c] as i64).abs() <= 6, "channel {}: {} vs {}", c, a[c], b[c]); }
    let t = decode_image(fx!("420.jpg"), &DecodeOpts { max_dim: 4, ..DecodeOpts::view() }).unwrap(); assert!(t.w <= 4);
}
