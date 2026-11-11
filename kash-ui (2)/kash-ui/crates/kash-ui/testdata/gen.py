#!/usr/bin/env python3
"""Regenerates the media decoder fixtures (needs Pillow + ffmpeg). Every image has a raw RGBA reference (`ref_<name>.rgba`)
produced by Pillow, which the unit tests compare against (PNG/BMP/GIF exactly, JPEG within a small mean error)."""
import subprocess, struct, io, os
from PIL import Image, ImageDraw
W, H = 48, 32
def base():
    im = Image.new("RGB", (W, H))
    px = im.load()
    for y in range(H):
        for x in range(W):
            px[x, y] = (x * 255 // (W - 1), y * 255 // (H - 1), (x * 3 + y * 5) * 255 // (3 * (W - 1) + 5 * (H - 1)))
    return im
def ref(name, im):
    open(f"ref_{name}.rgba", "wb").write(im.convert("RGBA").tobytes())
im = base()
im.save("rgb.png"); ref("rgb.png", im)
a = im.convert("RGBA"); ap = a.load()
for y in range(H):
    for x in range(W):
        r, g, b, _ = ap[x, y]; ap[x, y] = (r, g, b, 255 * x // (W - 1))
a.save("rgba.png"); ref("rgba.png", a)
p = im.quantize(16, dither=Image.NONE); p.info["transparency"] = 3; p.save("pal.png", transparency=3); ref("pal.png", Image.open("pal.png"))
g16 = Image.new("I;16", (W, H))
for y in range(H):
    for x in range(W): g16.putpixel((x, y), (x * 1311 + y * 97) % 65536)
g16.save("gray16.png")
open("ref_gray16.png.rgba", "wb").write(b"".join(bytes([g, g, g, 255]) for g in ((g16.getpixel((x, y)) >> 8) for y in range(H) for x in range(W))))
im.save("interlaced.png", interlace=1); ref("interlaced.png", im)
bw = Image.new("1", (W, H)); d = ImageDraw.Draw(bw); d.ellipse((4, 2, 44, 30), fill=1); bw.save("gray1.png"); ref("gray1.png", bw)
gl = im.convert("L"); gl.save("gray.png"); ref("gray.png", gl)
for name, sub in (("420", 2), ("444", 0), ("422", 1)):
    im.save(f"{name}.jpg", quality=90, subsampling=sub); ref(f"{name}.jpg", Image.open(f"{name}.jpg"))
im.save("restart.jpg", quality=90, subsampling=2, restart_marker_blocks=2); ref("restart.jpg", Image.open("restart.jpg"))
gl.save("gray.jpg", quality=90); ref("gray.jpg", Image.open("gray.jpg"))
im.save("prog.jpg", quality=85, progressive=True)
ex = Image.Exif(); ex[0x0112] = 6
im.save("orient6.jpg", quality=90, exif=ex)
im.save("rgb.bmp"); ref("rgb.bmp", im)
p.save("pal8.bmp"); ref("pal8.bmp", Image.open("pal8.bmp"))
im.convert("RGBA").save("rgba.bmp"); 
frames = []
for i in range(3):
    f = Image.new("RGB", (W, H), (20, 20, 40)); d = ImageDraw.Draw(f); d.ellipse((4 + i * 12, 6, 20 + i * 12, 22), fill=(255, 200 - i * 60, 40 + i * 80)); frames.append(f)
frames[0].save("anim.gif", save_all=True, append_images=frames[1:], duration=[80, 120, 160], loop=0, disposal=1)
for i, f in enumerate(Image.open("anim.gif").convert("RGBA") for _ in [0]):
    pass
gi = Image.open("anim.gif"); out = bytearray()
for i in range(gi.n_frames):
    gi.seek(i); out += gi.convert("RGBA").tobytes()
open("ref_anim.gif.rgba", "wb").write(bytes(out))
im.convert("P", palette=Image.ADAPTIVE, colors=32).save("interlaced.gif", interlace=True); ref("interlaced.gif", Image.open("interlaced.gif"))
# tiny MJPEG-AVI with a PCM audio track: 64x48, 10 fps, 12 frames
subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=64x48:rate=10:duration=1.2", "-f", "lavfi", "-i", "sine=frequency=440:duration=1.2:sample_rate=8000",
                "-c:v", "mjpeg", "-q:v", "3", "-pix_fmt", "yuvj420p", "-c:a", "pcm_s16le", "-ac", "1", "tiny.avi"], check=True)
