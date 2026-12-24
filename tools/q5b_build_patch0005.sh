#!/usr/bin/env bash
set -euo pipefail
REPO="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
DST="/tmp/sel4_q5b"
cd "$DST"

# Commit baseline 0001..0004 state on a local branch so git format-patch emits clean 0005
git config user.name "KashOS"
git config user.email "lead@kashos.org"
git checkout -B q5b-base >/dev/null 2>&1 || true
git add -A
git commit -m "baseline 0001..0004" >/dev/null 2>&1 || true

# Apply minimal surgical Q5b change:
# 1) libsel4/include/sel4/constants.h: add seL4_TCBFlag_linuxPersonality = 0x2 into seL4_TCBFlag_MASK
# 2) src/arch/x86/c_traps.c: when tcbFlags & seL4_TCBFlag_linuxPersonality, deliver syscall as UnknownSyscall(RAX) with all 18 regs
python3 - << 'PYEOF'
from pathlib import Path

ch = Path("libsel4/include/sel4/constants.h")
t = ch.read_text()
old = """    seL4_TCBFlag_fpuDisabled = 0x1,

    SEL4_FORCE_LONG_ENUM(seL4_TCBFlag),
    seL4_TCBFlag_MASK = seL4_TCBFlag_NoFlag
#ifdef CONFIG_HAVE_FPU
                        | seL4_TCBFlag_fpuDisabled
#endif"""
new = """    seL4_TCBFlag_fpuDisabled = 0x1,
    seL4_TCBFlag_linuxPersonality = 0x2,

    SEL4_FORCE_LONG_ENUM(seL4_TCBFlag),
    seL4_TCBFlag_MASK = seL4_TCBFlag_NoFlag
#ifdef CONFIG_HAVE_FPU
                        | seL4_TCBFlag_fpuDisabled
#endif
                        | seL4_TCBFlag_linuxPersonality"""
assert old in t, "constants.h anchor missing"
ch.write_text(t.replace(old, new, 1))

ct = Path("src/arch/x86/c_traps.c")
tc = ct.read_text()
old_c = """    c_entry_hook();

#ifdef TRACK_KERNEL_ENTRIES"""
new_c = """    c_entry_hook();

#ifdef CONFIG_ARCH_X86_64
    if (unlikely(NODE_STATE(ksCurThread)->tcbFlags & seL4_TCBFlag_linuxPersonality)) {
        handleUnknownSyscall(getRegister(NODE_STATE(ksCurThread), RAX));
        restore_user_context();
        UNREACHABLE();
    }
#endif

#ifdef TRACK_KERNEL_ENTRIES"""
assert old_c in tc, "c_traps.c anchor missing"
ct.write_text(tc.replace(old_c, new_c, 1))
PYEOF

git add libsel4/include/sel4/constants.h src/arch/x86/c_traps.c
git commit -m "x86_64: Add per-thread seL4_TCBFlag_linuxPersonality to trap syscall as UnknownSyscall(RAX)"
git format-patch -1 -o "$REPO/seL4-patches" --start-number 5

# Rebuild patched kernel.elf in WSL
OUT="/tmp/sel4_build_q5b"
rm -rf "$OUT"
mkdir -p "$OUT"
cp /tmp/sel4_build_base/init-cache.cmake "$OUT/init-cache.cmake"
cmake -S "$DST" -B "$OUT" -G Ninja -C "$OUT/init-cache.cmake"
ninja -C "$OUT"
ls -lh "$OUT/kernel.elf"
sha256sum "$OUT/kernel.elf"
echo "WSL_Q5B_KERNEL_OK"
