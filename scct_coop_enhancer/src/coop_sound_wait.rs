//! Co-op fix: scripts no longer wait on local audio in multiplayer maps.
//!
//! `EPattern::execLatentPlaySound` (native 1334) plays a sound, then sets the pattern's latent
//! action to 1333. Its poll (`0x10B91750`) asks the local audio subsystem (`vtable+0x80`)
//! whether the sound is still playing, and the script resumes only when it has stopped.
//! Each peer has its own audio, so the two peers resume on different simulation steps and
//! diverge (e.g. `P_02_CargoShip_Radio` runs `Sleep(30 + FRand() * 60)` right after the
//! intro, consuming the synced RNG one step apart).
//!
//! Hook the poll's audio query at `0x10B91785`: when `Level->bMultiplayerMap`
//! (`[[this+0x78]+0x5CC] & 1`) is set, answer "not playing" without asking the audio
//! subsystem. The wait then ends on the first poll, the next tick, identically on both peers,
//! the same path the engine takes for a sound that ended at once. The sound still plays.
//! Single-player is unchanged.
//!
//! (An earlier version skipped the latent action inside `execLatentPlaySound`; that froze the
//! host on the first tick of Cargo Ship, so the wait is now ended through the normal poll.)
//!
//! A counter at `base+0x00` counts skipped waits; its address goes in the trace header.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::trace::AsmBuilder;

pub const HOOK_VA: u32 = 0x10B9_1785;
pub const HOOK_ORIG: &[u8] = &[0xFF, 0x92, 0x80, 0x00, 0x00, 0x00]; // call [edx+0x80] (IsPlaying, ret 8)
const RESUME_VA: u32 = 0x10B9_178B; // test eax, eax: 0 ends the wait
pub const ALLOC_SIZE: usize = 0x1000;
const CODE_OFF: u32 = 0x10;

/// Address of the skip counter, kept in the trace header next to the RNG buffer pointer.
pub const TRACE_HDR_SKIP_COUNTER_OFF: usize = 0x94;

pub fn build_page(base_va: u32) -> (Vec<u8>, u32) {
    let mut a = AsmBuilder::with_limit(base_va + CODE_OFF, ALLOC_SIZE - CODE_OFF as usize);
    let stub = a.cur_va();
    // esi = pattern, ecx = audio subsystem, edx = its vtable, two arguments already pushed.
    a.emit(&[0x8B, 0x46, 0x78]); // mov eax, [esi+0x78] (Level)
    a.emit(&[0xF6, 0x80, 0xCC, 0x05, 0x00, 0x00, 0x01]); // test byte ptr [eax+0x5CC], 1
    a.jcc_rel8(0x75, "multiplayer"); // jnz multiplayer
    a.emit(HOOK_ORIG); // single-player: ask the audio subsystem as before
    a.jmp_external(RESUME_VA);
    a.label("multiplayer");
    a.emit(&[0x83, 0xC4, 0x08]); // add esp, 8 (drop the two arguments the callee would pop)
    a.emit(&[0xF0, 0xFF, 0x05]);
    a.u32(base_va); // lock inc dword ptr [counter]
    a.emit(&[0x31, 0xC0]); // xor eax, eax ("not playing")
    a.jmp_external(RESUME_VA);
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
            "SOUND WAIT",
            HOOK_VA,
            HOOK_ORIG,
            ALLOC_SIZE,
            build_page,
        )
    };
    if base != 0 {
        crate::scct_log!("  [SOUND WAIT] Co-op scripts no longer wait on local audio");
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_asks_audio_in_single_player_and_answers_not_playing_in_coop() {
        let base = 0x0700_0000u32;
        let (page, stub) = build_page(base);
        let s = (stub - base) as usize;
        let jmp_to = |at: usize| {
            assert_eq!(page[at], 0xE9);
            let rel = i32::from_le_bytes(page[at + 1..at + 5].try_into().unwrap());
            (base as i64 + at as i64 + 5 + rel as i64) as u32
        };
        assert_eq!(&page[s..s + 3], &[0x8B, 0x46, 0x78]);
        assert_eq!(&page[s + 10..s + 12], &[0x75, 0x0B]); // jnz over call(6) + jmp(5)
        assert_eq!(&page[s + 12..s + 18], HOOK_ORIG);
        assert_eq!(jmp_to(s + 18), RESUME_VA);
        assert_eq!(&page[s + 23..s + 26], &[0x83, 0xC4, 0x08]);
        assert_eq!(&page[s + 26..s + 29], &[0xF0, 0xFF, 0x05]);
        assert_eq!(u32::from_le_bytes(page[s + 29..s + 33].try_into().unwrap()), base);
        assert_eq!(&page[s + 33..s + 35], &[0x31, 0xC0]);
        assert_eq!(jmp_to(s + 35), RESUME_VA);
    }
}
