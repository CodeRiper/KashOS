use kashfs::parity::{self, ParityConfig};
use kashfs::BLOCK;

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    if data.len() < 8 {
        return Err(());
    }
    // Fuzz ParityConfig creation & bounds validation cleanly.
    let d_req = (data[0] as usize % 20).max(1);
    let p_req = (data[1] as usize % 6).max(1);
    let cfg = ParityConfig::new(d_req, p_req).map_err(|_| ())?;

    // Keep test slice compact for fast throughput (zeroing bytes beyond slice).
    let k = cfg.data_shards.min(8);
    let p = cfg.parity_shards.min(3);
    let eff = ParityConfig::new(k, p).map_err(|_| ())?;

    let mut data_blks = vec![[0u8; BLOCK]; k];
    let fill_len = data.len().min(BLOCK);
    for (idx, blk) in data_blks.iter_mut().enumerate() {
        for j in 0..fill_len.min(64) {
            blk[j] = data[(j + idx * 13) % data.len()];
        }
    }
    let data_refs: Vec<&[u8; BLOCK]> = data_blks.iter().collect();
    let parity_blks = parity::encode_stripe(eff, &data_refs).map_err(|_| ())?;

    let total = eff.total_shards();
    let mut shards: Vec<Option<[u8; BLOCK]>> = Vec::with_capacity(total);
    let erasures_mask = u32::from_le_bytes([data[2], data[3], data[4], data[5]]);
    let mut erased = 0usize;
    for idx in 0..k {
        if ((erasures_mask >> (idx % 16)) & 1) != 0 {
            shards.push(None);
            erased += 1;
        } else {
            shards.push(Some(data_blks[idx]));
        }
    }
    for j in 0..p {
        if ((erasures_mask >> ((16 + j) % 31)) & 1) != 0 {
            shards.push(None);
            erased += 1;
        } else {
            shards.push(Some(parity_blks[j]));
        }
    }

    let res = parity::recover_stripe(eff, &mut shards);
    if erased <= p {
        let rec = res.map_err(|_| ())?;
        assert_eq!(rec.len(), erased);
        for d in 0..k {
            assert_eq!(shards[d].unwrap(), data_blks[d]);
        }
        Ok(())
    } else {
        assert!(res.is_err());
        Err(())
    }
}
