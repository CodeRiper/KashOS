#!/usr/bin/env bash
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
SRC="/tmp/sel4_q5b"
BUILD="/tmp/sel4_build_q5b"

cd "$SRC"
# Reset back to commit right after patch 0004 (before old 0005)
git reset --hard HEAD~1

python3 - <<'PY'
from pathlib import Path

# 1. constants.h
p = Path("libsel4/include/sel4/constants.h")
s = p.read_text()
assert "seL4_TCBFlag_linuxPersonality" not in s
s = s.replace(
    "    seL4_TCBFlag_fpuDisabled = 0x1,\n",
    "    seL4_TCBFlag_fpuDisabled = 0x1,\n    seL4_TCBFlag_linuxPersonality = 0x2,\n",
    1,
)
s = s.replace(
    "#endif\n} seL4_TCBFlag;",
    "#endif\n                        | seL4_TCBFlag_linuxPersonality\n} seL4_TCBFlag;",
    1,
)
p.write_text(s)

# 2. statedata.h
p = Path("include/arch/x86/arch/64/mode/model/statedata.h")
s = p.read_text()
s = s.replace(
    "extern word_t x64KSIRQStack[CONFIG_MAX_NUM_NODES][IRQ_STACK_SIZE + 2] ALIGN(64) VISIBLE SKIM_BSS;",
    "extern word_t x64KSIRQStack[CONFIG_MAX_NUM_NODES][IRQ_STACK_SIZE + 2] ALIGN(64) VISIBLE SKIM_BSS;\n"
    "extern word_t x64KSLinuxSavedRSP[CONFIG_MAX_NUM_NODES] VISIBLE SKIM_BSS;",
    1,
)
p.write_text(s)

# 3. statedata.c
p = Path("src/arch/x86/64/model/statedata.c")
s = p.read_text()
s = s.replace(
    "word_t x64KSIRQStack[CONFIG_MAX_NUM_NODES][IRQ_STACK_SIZE + 2] ALIGN(64) VISIBLE SKIM_BSS;",
    "word_t x64KSIRQStack[CONFIG_MAX_NUM_NODES][IRQ_STACK_SIZE + 2] ALIGN(64) VISIBLE SKIM_BSS;\n"
    "word_t x64KSLinuxSavedRSP[CONFIG_MAX_NUM_NODES] VISIBLE SKIM_BSS;",
    1,
)
p.write_text(s)

# 4. traps.S
p = Path("src/arch/x86/64/traps.S")
s = p.read_text()
old = "BEGIN_FUNC(handle_fastsyscall)\n    LOAD_KERNEL_AS(rsp)"
new = (
    "BEGIN_FUNC(handle_fastsyscall)\n"
    "#ifndef ENABLE_SMP_SUPPORT\n"
    "    movq    %rsp, x64KSLinuxSavedRSP(%rip)\n"
    "#endif\n"
    "    LOAD_KERNEL_AS(rsp)"
)
assert old in s, "handle_fastsyscall marker missing"
s = s.replace(old, new, 1)
p.write_text(s)

# 5. c_traps.c (strictly inside c_handle_syscall, after NODE_LOCK_SYS)
p = Path("src/arch/x86/c_traps.c")
s = p.read_text()
marker = "    NODE_LOCK_SYS;\n\n    c_entry_hook();\n"
insert = (
    "    NODE_LOCK_SYS;\n\n"
    "    c_entry_hook();\n\n"
    "#if defined(CONFIG_ARCH_X86_64) && !defined(ENABLE_SMP_SUPPORT)\n"
    "    if (unlikely(NODE_STATE(ksCurThread)->tcbFlags & seL4_TCBFlag_linuxPersonality)) {\n"
    "        tcb_t *linux_t = NODE_STATE(ksCurThread);\n"
    "        setRegister(linux_t, RSP, x64KSLinuxSavedRSP[CURRENT_CPU_INDEX()]);\n"
    "        x64KSLinuxSavedRSP[CURRENT_CPU_INDEX()] = 0;\n"
    "        setRegister(linux_t, Error, 0);\n"
    "        setRegister(linux_t, RCX, getRegister(linux_t, NextIP));\n"
    "        setRegister(linux_t, R11, getRegister(linux_t, FLAGS));\n"
    "        handleUnknownSyscall(getRegister(linux_t, RAX));\n"
    "        restore_user_context();\n"
    "        UNREACHABLE();\n"
    "    }\n"
    "#endif\n"
)
assert s.count(marker) == 1, f"expected 1 c_handle_syscall marker, got {s.count(marker)}"
s = s.replace(marker, insert, 1)
p.write_text(s)
PY

git diff --stat
git add -A
git commit -m "x86_64: Add per-thread seL4_TCBFlag_linuxPersonality preserving RSP/RCX/R11 via iretq"
rm -f "$ROOT"/seL4-patches/0005-*.patch
git format-patch -1 -o "$ROOT/seL4-patches"

ninja -C "$BUILD" kernel.elf
cp "$BUILD/kernel.elf" "$ROOT/tmp/q5b_kernel.elf"
sha256sum "$BUILD/kernel.elf"
ls -lh "$ROOT/tmp/q5b_kernel.elf"
