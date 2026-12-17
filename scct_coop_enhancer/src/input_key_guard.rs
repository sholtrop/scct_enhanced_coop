//! Fix: crash on an out-of-range key event (seen with Nucleus, e.g. pressing its End hotkey).
//!
//! `UInput::PreProcess(iKey, State, Delta)` (`0x10A365F0`, `UInput` vtable `0x110D44F4` slot 28)
//! uses the key number as an index into its key-state table (`[this + iKey + 0xF7C]`) without
//! checking it. Real keys are 0..255 (`EInputKey` is a byte); an event with a larger number
//! crashes there (Windows: access violation at `splintercell3.exe+0x136694`, three times on the
//! host while loading Cargo Ship, 2026-12-17). Such events come from outside the game (input
//! hooks such as Nucleus's); the game never makes them.
//!
//! The hook at the function's start drops any event whose key is above 255 (returns 0, the
//! same answer the function gives for an event it swallows), so `Process` is not called for it.
//! Every real key behaves as before. A counter at `+0x00` counts dropped events.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::trace::AsmBuilder;

pub const HOOK_VA: u32 = 0x10A3_65F0;
/// `mov edx, [esp+8]; sub esp, 0xC`
pub const HOOK_ORIG: &[u8] = &[0x8B, 0x54, 0x24, 0x08, 0x83, 0xEC, 0x0C];
const RESUME_VA: u32 = 0x10A3_65F7;
pub const ALLOC_SIZE: usize = 0x1000;
const CODE_OFF: u32 = 0x10;

pub fn build_page(base: u32) -> (Vec<u8>, u32) {
    let mut a = AsmBuilder::with_limit(base + CODE_OFF, 0x80);
    let stub = a.cur_va();
    a.emit(&[0x81, 0x7C, 0x24, 0x04, 0xFF, 0x00, 0x00, 0x00]); // cmp dword [esp+4], 255
    a.jcc_rel8(0x77, "drop"); // ja drop (unsigned: also catches negative numbers)
    a.emit(HOOK_ORIG);
    a.jmp_external(RESUME_VA);
    a.label("drop");
    a.emit(&[0xF0, 0xFF, 0x05]);
    a.u32(base); // lock inc [dropped]
    a.emit(&[0x31, 0xC0]); // xor eax, eax
    a.emit(&[0xC2, 0x0C, 0x00]); // ret 0xC
    let code = a.finish();
    let mut page = vec![0u8; CODE_OFF as usize + code.len()];
    page[CODE_OFF as usize..].copy_from_slice(&code);
    (page, stub)
}

/// Returns the counter address, or 0 if not installed.
#[cfg(windows)]
pub unsafe fn install(
    h_process: windows_sys::Win32::Foundation::HANDLE,
    write_fn: unsafe fn(windows_sys::Win32::Foundation::HANDLE, usize, &[u8], bool),
) -> usize {
    let base = unsafe {
        crate::trace::install_page_trampoline(
            h_process,
            write_fn,
            "INPUT GUARD",
            HOOK_VA,
            HOOK_ORIG,
            ALLOC_SIZE,
            build_page,
        )
    };
    if base != 0 {
        crate::scct_log!("  [INPUT GUARD] Out-of-range key events are now ignored (crash fix)");
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_shape() {
        let base = 0x0700_0000u32;
        let (page, stub) = build_page(base);
        let s = (stub - base) as usize;
        assert_eq!(&page[s..s + 8], &[0x81, 0x7C, 0x24, 0x04, 0xFF, 0x00, 0x00, 0x00]);
        assert_eq!(page[s + 8], 0x77);
        assert_eq!(&page[s + 10..s + 17], HOOK_ORIG);
        assert_eq!(page[s + 17], 0xE9);
        assert_eq!(RESUME_VA, HOOK_VA + HOOK_ORIG.len() as u32);
        assert_eq!(&page[page.len() - 5..], &[0x31, 0xC0, 0xC2, 0x0C, 0x00]);
        if let Ok(p) = std::env::var("GUARD_PAGE_DUMP") {
            std::fs::write(p, &page).unwrap();
        }
    }
}
