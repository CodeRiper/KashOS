//! Shared Read-Only Font Slab (`KFNT`) mapped NX+RO into `ui-pd` and every `app_host` PD.
//!
//! Allocates the 5 font files (~2.69 MiB) ONCE in physical RAM (`1 x 2 MiB + 180 x 4 KiB`),
//! removing 2.82 MiB from `ui-pd` and eliminating per-app font duplication inside `.kapp` bundles.

use crate::elf_spawn::{
    ensure_root_high_vspace, RIGHTS_READ_RECV, RIGHTS_RW, SEL4_X86_EXECUTE_NEVER,
};
use crate::syscall::{
    sel4_cnode_copy, sel4_cnode_move, sel4_x86_page_map, sel4_x86_page_table_map,
    sel4_x86_page_unmap, CAP_INIT_THREAD_CNODE, CAP_INIT_THREAD_VSPACE, OBJ_X86_PAGE_TABLE,
};
use crate::bootinfo::IpcBuffer;

pub const SHARED_FONTS_VADDR: usize = 0x3C00_0000;
pub const SHARED_FONTS_MAGIC: u32 = 0x544E_464B; // "KFNT"
pub const FONT_4K_COUNT: usize = 180;
pub const FONT_SLAB_BYTES: usize = 2 * 1024 * 1024 + FONT_4K_COUNT * 4096; // 2,834,432 B

const ROOT_FONT_2M_SCRATCH: usize = 0x80_0A00_0000;
const ROOT_FONT_4K_SCRATCH: usize = 0x80_0C00_0000;

static FONT_REGULAR: &[u8] = include_bytes!(
    "../../../../../kash-ui/kash-ui/crates/kash-ui-core/assets/fonts/Inter-Regular.otf"
);
static FONT_MEDIUM: &[u8] = include_bytes!(
    "../../../../../kash-ui/kash-ui/crates/kash-ui-core/assets/fonts/Inter-Medium.otf"
);
static FONT_SEMIBOLD: &[u8] = include_bytes!(
    "../../../../../kash-ui/kash-ui/crates/kash-ui-core/assets/fonts/Inter-SemiBold.otf"
);
static FONT_BOLD: &[u8] = include_bytes!(
    "../../../../../kash-ui/kash-ui/crates/kash-ui-core/assets/fonts/Inter-Bold.otf"
);
static FONT_MONO: &[u8] = include_bytes!(
    "../../../../../kash-ui/kash-ui/crates/kash-ui-core/assets/fonts/DejaVuSansMono.ttf"
);

struct FontSlabState {
    ready: bool,
    cap_2m: usize,
    vault_cnode: usize,
    ui_vault_cnode: usize,
    root_pt_ready: bool,
}

static mut FONT_SLAB: FontSlabState = FontSlabState {
    ready: false,
    cap_2m: 0,
    vault_cnode: 0,
    ui_vault_cnode: 0,
    root_pt_ready: false,
};

#[inline]
fn copy_slab_chunk(dst: &mut [u8], global_off: usize) {
    let fonts: [&[u8]; 5] = [FONT_REGULAR, FONT_MEDIUM, FONT_SEMIBOLD, FONT_BOLD, FONT_MONO];
    let mut hdr = [0u8; 128];
    hdr[0..4].copy_from_slice(&SHARED_FONTS_MAGIC.to_le_bytes());
    hdr[4..8].copy_from_slice(&5u32.to_le_bytes());
    let mut cursor = 128usize;
    let mut ranges = [(0usize, 0usize); 5];
    for (i, f) in fonts.iter().enumerate() {
        let len = f.len();
        hdr[64 + i * 8..68 + i * 8].copy_from_slice(&(cursor as u32).to_le_bytes());
        hdr[68 + i * 8..72 + i * 8].copy_from_slice(&(len as u32).to_le_bytes());
        ranges[i] = (cursor, cursor + len);
        cursor = (cursor + len + 15) & !15;
    }

    let chunk_end = global_off + dst.len();
    dst.fill(0);

    // Header [0..128)
    if global_off < 128 {
        let lo = global_off;
        let hi = chunk_end.min(128);
        dst[..hi - lo].copy_from_slice(&hdr[lo..hi]);
    }
    // Font payloads
    for (i, f) in fonts.iter().enumerate() {
        let (r_lo, r_hi) = ranges[i];
        let lo = global_off.max(r_lo);
        let hi = chunk_end.min(r_hi);
        if hi > lo {
            let src_lo = lo - r_lo;
            let src_hi = hi - r_lo;
            let dst_lo = lo - global_off;
            let dst_hi = hi - global_off;
            dst[dst_lo..dst_hi].copy_from_slice(&f[src_lo..src_hi]);
        }
    }
}

/// Allocate and populate the single physical shared font slab (`1 x 2 MiB + 180 x 4 KiB`) once.
// SAFETY: Single-threaded rootserver initialization with valid untyped & IPC buffer.
pub unsafe fn init_shared_fonts(
    root_ut: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(FONT_SLAB) };
    if st.ready {
        return Ok(());
    }
    // SAFETY: Single-threaded rootserver init ensures root high VSpace scratch PD/PDPT exists.
    unsafe { ensure_root_high_vspace(root_ut, dest_slot, ipc)? };

    let total_data = 128
        + ((FONT_REGULAR.len() + 15) & !15)
        + ((FONT_MEDIUM.len() + 15) & !15)
        + ((FONT_SEMIBOLD.len() + 15) & !15)
        + ((FONT_BOLD.len() + 15) & !15)
        + ((FONT_MONO.len() + 15) & !15);
    if total_data > FONT_SLAB_BYTES {
        return Err(901);
    }

    let cap_2m = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Allocates one 2 MiB frame, maps temporarily at `ROOT_FONT_2M_SCRATCH`, copies font bytes, and unmaps.
    unsafe {
        crate::meminfo::alloc_2m(cap_2m, crate::meminfo::MemCategory::SharedFrames, ipc)?;
        sel4_x86_page_map(
            cap_2m,
            CAP_INIT_THREAD_VSPACE,
            ROOT_FONT_2M_SCRATCH,
            RIGHTS_RW,
            SEL4_X86_EXECUTE_NEVER,
            ipc,
        )?;
        let dst = core::slice::from_raw_parts_mut(ROOT_FONT_2M_SCRATCH as *mut u8, 2 * 1024 * 1024);
        copy_slab_chunk(dst, 0);
        let _ = sel4_x86_page_unmap(cap_2m);
    }

    let vault_cnode = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Allocates root-owned 256-slot CNode to vault the 180 tail 4 KiB font frame capabilities.
    unsafe { crate::meminfo::alloc_cnode_obj(8, vault_cnode, ipc)? }; // 256 slots

    if !st.root_pt_ready {
        let pt = *dest_slot;
        *dest_slot += 1;
        // SAFETY: Allocates and maps one scratch PageTable at `ROOT_FONT_4K_SCRATCH` for populating tail 4K font frames.
        unsafe {
            crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt, ipc)?;
            sel4_x86_page_table_map(pt, CAP_INIT_THREAD_VSPACE, ROOT_FONT_4K_SCRATCH, 0, ipc)?;
        }
        st.root_pt_ready = true;
    }

    let tmp_slot = *dest_slot;
    *dest_slot += 1;
    for i in 0..FONT_4K_COUNT {
        let off = 2 * 1024 * 1024 + i * 4096;
        // SAFETY: Allocates 4K font tail frame, populates chunk via temporary scratch mapping, unmaps, and vaults.
        unsafe {
            crate::meminfo::alloc_4k(tmp_slot, crate::meminfo::MemCategory::SharedFrames, ipc)?;
            sel4_x86_page_map(
                tmp_slot,
                CAP_INIT_THREAD_VSPACE,
                ROOT_FONT_4K_SCRATCH,
                RIGHTS_RW,
                SEL4_X86_EXECUTE_NEVER,
                ipc,
            )?;
            let dst = core::slice::from_raw_parts_mut(ROOT_FONT_4K_SCRATCH as *mut u8, 4096);
            copy_slab_chunk(dst, off);
            let _ = sel4_x86_page_unmap(tmp_slot);
            sel4_cnode_move(
                vault_cnode,
                i,
                8,
                CAP_INIT_THREAD_CNODE,
                tmp_slot,
                64,
                ipc,
            )?;
        }
    }

    st.cap_2m = cap_2m;
    st.vault_cnode = vault_cnode;
    st.ready = true;
    crate::println!(
        "[fonts] shared RO KFNT slab ready: 1x2M + {}x4K ({} KiB, payload={} B)",
        FONT_4K_COUNT,
        FONT_SLAB_BYTES / 1024,
        total_data
    );
    Ok(())
}

/// Map the shared read-only NX `KFNT` slab at `SHARED_FONTS_VADDR` into a target PD `pml4`.
/// Copied read-only mapping caps are vaulted in `dst_vault_cnode` (8-bit CNode, root-owned)
/// so the target PD holds ZERO font capabilities and revoking `ut_cap` unmaps cleanly.
// SAFETY: `init_shared_fonts` must have succeeded; `dst_vault_cnode` must be a valid empty 8-bit CNode.
pub unsafe fn map_shared_fonts_into_pml4(
    pml4: usize,
    dst_vault_cnode: usize,
    pt_cap_slot: usize,
    tmp_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    // SAFETY: Single-threaded rootserver event loop reads initialized `FONT_SLAB` metadata.
    let st = unsafe { &*core::ptr::addr_of!(FONT_SLAB) };
    if !st.ready {
        return Err(902);
    }

    // 1. Map the 2 MiB large page at 0x3C00_0000 (READ-ONLY + NX).
    // SAFETY: Copies read-only cap for `cap_2m`, maps NX+RO into `pml4`, and vaults copy in root-owned CNode.
    unsafe {
        sel4_cnode_copy(
            CAP_INIT_THREAD_CNODE,
            tmp_slot,
            64,
            CAP_INIT_THREAD_CNODE,
            st.cap_2m,
            64,
            RIGHTS_READ_RECV,
            ipc,
        )?;
        sel4_x86_page_map(
            tmp_slot,
            pml4,
            SHARED_FONTS_VADDR,
            RIGHTS_READ_RECV,
            SEL4_X86_EXECUTE_NEVER,
            ipc,
        )?;
        sel4_cnode_move(
            dst_vault_cnode,
            FONT_4K_COUNT,
            8,
            CAP_INIT_THREAD_CNODE,
            tmp_slot,
            64,
            ipc,
        )?;
    }

    // 2. Map the 4 KiB tail PageTable at 0x3C20_0000 and populate all 180 tail 4 KiB RO+NX pages.
    // SAFETY: Maps tail PT and read-only copies of all 180 4K font frames into `pml4`, vaulting caps in root CNode.
    unsafe {
        sel4_x86_page_table_map(pt_cap_slot, pml4, SHARED_FONTS_VADDR + 2 * 1024 * 1024, 0, ipc)?;
        for i in 0..FONT_4K_COUNT {
            sel4_cnode_copy(
                CAP_INIT_THREAD_CNODE,
                tmp_slot,
                64,
                st.vault_cnode,
                i,
                8,
                RIGHTS_READ_RECV,
                ipc,
            )?;
            sel4_x86_page_map(
                tmp_slot,
                pml4,
                SHARED_FONTS_VADDR + 2 * 1024 * 1024 + i * 4096,
                RIGHTS_READ_RECV,
                SEL4_X86_EXECUTE_NEVER,
                ipc,
            )?;
            sel4_cnode_move(
                dst_vault_cnode,
                i,
                8,
                CAP_INIT_THREAD_CNODE,
                tmp_slot,
                64,
                ipc,
            )?;
        }
    }
    Ok(())
}

/// Convenience helper for permanent `ui-pd`: allocates its own root vault CNode & PT from `meminfo`.
// SAFETY: Called once immediately after spawning `ui-pd`.
pub unsafe fn map_shared_fonts_into_ui(
    pml4: usize,
    root_ut: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    // SAFETY: Ensures single physical shared font slab is initialized before mapping into `ui-pd`.
    unsafe { init_shared_fonts(root_ut, dest_slot, ipc)? };
    let dst_vault = *dest_slot;
    *dest_slot += 1;
    let pt_slot = *dest_slot;
    *dest_slot += 1;
    let tmp_slot = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Allocates permanent vault CNode and PT for `ui-pd` and maps RO+NX font slab.
    unsafe {
        crate::meminfo::alloc_cnode_obj(8, dst_vault, ipc)?;
        crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt_slot, ipc)?;
        map_shared_fonts_into_pml4(pml4, dst_vault, pt_slot, tmp_slot, ipc)?;
        (*core::ptr::addr_of_mut!(FONT_SLAB)).ui_vault_cnode = dst_vault;
    }
    Ok(())
}
