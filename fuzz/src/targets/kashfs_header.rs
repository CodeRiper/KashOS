use crate::FuzzRng;
use kashfs::crypto::{self, KdfParams, Key32, Rng, NONCE, TAG};
use kashfs::header::{self, SLOTS};
use kashfs::{BLOCK, Result as KashResult};
use zeroize::Zeroize;

struct TestRng<'a>(&'a mut FuzzRng);

impl<'a> Rng for TestRng<'a> {
    fn fill(&mut self, out: &mut [u8]) -> KashResult<()> {
        for b in out.iter_mut() {
            *b = self.0.next_u8();
        }
        Ok(())
    }
}

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    if data.len() < 128 {
        return Err(());
    }

    let mut blk = [0u8; BLOCK];
    let copy_len = data.len().min(BLOCK);
    blk[..copy_len].copy_from_slice(&data[..copy_len]);

    let mut rng = FuzzRng::new(0xCAFE_BABE_1122_3344);
    let kdf = KdfParams::TEST;
    let kek = Key32([0x42u8; 32]);
    let vmk = Key32([0x99u8; 32]);

    let mut any_valid = false;

    // Test 1: Direct slot opening with KEK
    for slot_idx in 0..SLOTS {
        let r = 32 + slot_idx * 72..32 + (slot_idx + 1) * 72;
        let mut nonce = [0u8; NONCE];
        nonce.copy_from_slice(&blk[r.start..r.start + NONCE]);
        let mut body = [0u8; 32];
        body.copy_from_slice(&blk[r.start + NONCE..r.start + NONCE + 32]);
        let mut tag = [0u8; TAG];
        tag.copy_from_slice(&blk[r.start + NONCE + 32..r.end]);

        let a = crypto::aad(b"kashfs/v1/slot", slot_idx as u64);
        if crypto::open(&kek, &nonce, a.as_slice(), &mut body, &tag).is_ok() {
            any_valid = true;
        }
        body.zeroize();
    }

    // Test 2: put_slot_kek with fuzz-controlled slot index
    let fuzz_slot = data[0] as usize;
    {
        let mut trng = TestRng(&mut rng);
        if header::put_slot_kek(&mut blk, &mut trng, &kek, fuzz_slot, &vmk).is_ok() {
            assert!(fuzz_slot < SLOTS);
            any_valid = true;
        }
    }

    // Test 3: wipe_slot with fuzz-controlled slot index
    let wipe_idx = data[1] as usize;
    {
        let mut trng = TestRng(&mut rng);
        if header::wipe_slot(&mut blk, &mut trng, wipe_idx).is_ok() {
            assert!(wipe_idx < SLOTS);
            any_valid = true;
        }
    }

    // Test 4: Periodic full unlock (tested on 1/128 of inputs to maintain high throughput)
    if (data[2] & 0x7F) == 0 {
        let pass = if data.len() > 32 { &data[3..19] } else { b"fuzzpass" };
        if let Ok((found_vmk, slot)) = header::unlock(&blk, pass, &kdf) {
            assert!(slot < SLOTS);
            assert_ne!(found_vmk.0, [0u8; 32]);
            any_valid = true;
        }
    }

    if any_valid {
        Ok(())
    } else {
        Err(())
    }
}
