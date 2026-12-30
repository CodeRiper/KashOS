# S2: Compromised Dev Seed Removal & Git History Purge

1. Old `tools/kapp_dev.seed` (public key `747df1cd...48f2`) was **compromised** by existing in the repository and source zips. It MUST be treated as permanently untrusted.
2. A fresh 32-byte Ed25519 seed was generated offline with OS CSPRNG (`os.urandom(32)`) and stored **outside the workspace** at `~/.kashos/kapp_release.seed`.
3. `KAPP_ROOT_PUBKEY` in `kash-os-v0.3/kash-os/crates/kash-kapp/src/lib.rs` was replaced with `941039d5...3aab` and all `.kapp` bundles were re-signed against the new key.
4. `tools/kapp_dev.seed` was deleted from the working tree and `HEAD`, and `*.seed`, `*.key`, `*.pem` were added to `.gitignore`.
5. **History rewrite note:** Removing `tools/kapp_dev.seed` from past commits on `origin/main` requires rewriting and force-pushing remote Git history (explicit owner action):

```bash
pip install git-filter-repo
git filter-repo --path tools/kapp_dev.seed --invert-paths
git push --force origin main
```
