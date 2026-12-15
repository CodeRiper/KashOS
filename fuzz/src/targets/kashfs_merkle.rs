use kashfs::merkle;

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    if data.is_empty() {
        return Err(());
    }
    merkle::fuzz_verify_frame(data);

    // Also test proof builder/verifier with arbitrary block slices (`<= 8` leaves).
    let n_leaves = ((data[0] as usize) % 8).max(1);
    let mut leaves = Vec::with_capacity(n_leaves);
    for idx in 0..n_leaves {
        let mut blk = [0u8; kashfs::BLOCK];
        for (j, b) in blk.iter_mut().enumerate().take(64) {
            *b = data[(idx * 17 + j) % data.len()];
        }
        leaves.push(merkle::leaf_hash(idx as u64, &blk));
    }
    let root = merkle::root_from_leaves(&leaves);
    let target = (data[data.len() - 1] as usize) % n_leaves;
    let proof = merkle::build_proof(&leaves, target).map_err(|_| ())?;
    merkle::verify_proof(&leaves[target], &proof, &root).map_err(|_| ())?;
    Ok(())
}
