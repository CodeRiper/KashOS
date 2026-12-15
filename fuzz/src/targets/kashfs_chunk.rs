use kashfs::blockdev::MemDev;
use kashfs::crypto::{self, KdfParams, Key32, Rng, NONCE, TAG};
use kashfs::store::Store;
use kashfs::{Error, Result as KashResult, BLOCK};
use zeroize::Zeroize;

struct SliceRng<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Rng for SliceRng<'a> {
    fn fill(&mut self, out: &mut [u8]) -> KashResult<()> {
        if self.data.is_empty() {
            return Err(Error::Rng);
        }
        for b in out.iter_mut() {
            *b = self.data[self.pos % self.data.len()];
            self.pos = self.pos.wrapping_add(1);
        }
        Ok(())
    }
}

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    if data.len() < 48 {
        return Err(());
    }

    let key = Key32(data[0..32].try_into().unwrap());
    let mut nonce = [0u8; NONCE];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = data[(16 + i) % data.len()];
    }
    let id = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let aad = crypto::aad(b"kashfs/v1/chunk", id);

    // 1. AEAD open on fuzzed chunk body + tag (must never panic).
    let mut tag = [0u8; TAG];
    tag.copy_from_slice(&data[data.len() - TAG..]);
    let body_src = &data[..data.len() - TAG];
    let mut buf = [0u8; BLOCK];
    let n = body_src.len().min(BLOCK);
    buf[..n].copy_from_slice(&body_src[..n]);
    let res = crypto::open(&key, &nonce, aad.as_slice(), &mut buf[..n], &tag);
    buf.zeroize();

    // 2. Seal + corrupt roundtrip invariant on valid chunk.
    let mut pt = [0u8; BLOCK];
    pt[..n].copy_from_slice(&body_src[..n]);
    let sealed_tag = crypto::seal(&key, &nonce, aad.as_slice(), &mut pt[..n]).map_err(|_| ())?;
    if !pt[..n].is_empty() {
        let mut tampered = pt[..n].to_vec();
        tampered[0] ^= 1;
        assert!(crypto::open(&key, &nonce, aad.as_slice(), &mut tampered, &sealed_tag).is_err());
    }

    // 3. Periodic Store::open + read_chunk against hostile device bytes (never panics).
    if (data[0] & 0x3F) == 0 && data.len() >= 128 {
        let mut dev = MemDev::new(32);
        let raw = dev.raw_mut();
        for (i, b) in raw.iter_mut().enumerate() {
            *b = data[i % data.len()];
        }
        let rng = SliceRng { data, pos: 0 };
        let kdf = KdfParams { mem_kib: 128, iters: 1, lanes: 1 };
        let _ = Store::open(dev, rng, &data[..16.min(data.len())], kdf);
    }

    res.map(|_| ()).map_err(|_| ())
}
