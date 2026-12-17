//! Co-op fix: conversations and interrogations no longer wait on local audio.
//!
//! `Speech(...)` / `Talk(...)` (natives 1407 / 1408) are latent: the pattern waits in the poll
//! at `0x10B98610` until the line is over. Retail decides "over" by asking the local audio
//! (`[pawn+0x15D0]+0x0C` busy flag, then `audio->vtable+0x88(pawn)`, "still talking?").
//! Each peer has its own audio, so the two games can move on to the next line on different
//! steps (the same problem `LatentPlaySound` had, see `coop_sound_wait.rs`).
//!
//! Hook at `0x10B98746` (after the retail "speaker gone / interrupted" check, which stays):
//! in single-player the original code runs. In co-op the line is over when lockstep time
//! (`Level.TimeSeconds`, `[Level+0x430]`) since the line started reaches the line's length
//! (`USound` vtable `+0x60`, the same value the game uses for progress). Both are the same on
//! both PCs. The sound still plays normally; only the wait ignores the local audio.
//!
//! State: 64 entries `(pattern, sound, start, length)`, cleared when the level changes
//! (other `Level` or `TimeSeconds` going back). Page: `+0x00` lines ended by time (counter),
//! `+0x04` level, `+0x08` last time, `+0x40` entries, code at `+0x440`.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::trace::AsmBuilder;

pub const HOOK_VA: u32 = 0x10B9_8746;
/// `mov eax, [esi+0x4DC]` (the line's sound)
pub const HOOK_ORIG: &[u8] = &[0x8B, 0x86, 0xDC, 0x04, 0x00, 0x00];
const SP_RESUME_VA: u32 = 0x10B9_874C;
const FINISH_VA: u32 = 0x10B9_878F; // latent action = 0 (line over)
const WAIT_VA: u32 = 0x10B9_8799; // keep waiting
pub const ALLOC_SIZE: usize = 0x1000;
const ENTRIES_OFF: u32 = 0x40;
const ENTRIES: u32 = 64;
const CODE_OFF: u32 = 0x440;

pub fn build_page(base: u32) -> (Vec<u8>, u32) {
    let entries = base + ENTRIES_OFF;
    let mut a = AsmBuilder::with_limit(base + CODE_OFF, ALLOC_SIZE - CODE_OFF as usize);
    let stub = a.cur_va();
    // esi = pattern, edi saved on the stack by the poll; eax/ecx/edx are free here.
    a.emit(&[0x8B, 0x46, 0x78]); // mov eax, [esi+0x78] (Level)
    a.emit(&[0xF6, 0x80, 0xCC, 0x05, 0x00, 0x00, 0x01]); // test byte [eax+0x5CC], 1 (bMultiplayerMap)
    a.jcc_rel8(0x75, "mp");
    a.emit(HOOK_ORIG); // single-player: original code
    a.jmp_external(SP_RESUME_VA);

    a.label("mp");
    a.emit(&[0x53]); // push ebx
    a.emit(&[0x8B, 0x9E, 0xDC, 0x04, 0x00, 0x00]); // mov ebx, [esi+0x4DC] (sound)
    a.emit(&[0x85, 0xDB]); // test ebx, ebx
    a.jcc_rel32(0x84, "finish"); // no sound: line over
    a.emit(&[0x8B, 0x4E, 0x78]); // mov ecx, [esi+0x78] (Level)
    a.emit(&[0xD9, 0x81, 0x30, 0x04, 0x00, 0x00]); // fld dword [ecx+0x430] (now)
    a.emit(&[0x3B, 0x0D]);
    a.u32(base + 4); // cmp ecx, [level]
    a.jcc_rel8(0x75, "reset");
    a.emit(&[0xD9, 0x05]);
    a.u32(base + 8); // fld dword [last]
    a.emit(&[0xDF, 0xF1]); // fcomip st0, st1 (last vs now, pops)
    a.jcc_rel8(0x77, "reset"); // last > now: a new level started
    a.jcc_rel8(0xEB, "kept");
    a.label("reset");
    a.emit(&[0x89, 0x0D]);
    a.u32(base + 4); // mov [level], ecx
    a.emit(&[0x57, 0x51]); // push edi; push ecx
    a.emit(&[0xBF]);
    a.u32(entries); // mov edi, entries
    a.emit(&[0xB9]);
    a.u32(ENTRIES * 4); // mov ecx, dwords
    a.emit(&[0x31, 0xC0]); // xor eax, eax
    a.emit(&[0xF3, 0xAB]); // rep stosd
    a.emit(&[0x59, 0x5F]); // pop ecx; pop edi
    a.label("kept");
    a.emit(&[0xD9, 0x15]);
    a.u32(base + 8); // fst dword [last] (st0 = now)
    // find this pattern
    a.emit(&[0xBA]);
    a.u32(entries); // mov edx, entries
    a.emit(&[0xB8]);
    a.u32(ENTRIES); // mov eax, count
    a.label("find");
    a.emit(&[0x39, 0x32]); // cmp [edx], esi
    a.jcc_rel8(0x74, "found");
    a.emit(&[0x83, 0xC2, 0x10]); // add edx, 16
    a.emit(&[0x48]); // dec eax
    a.jcc_rel8(0x75, "find");
    a.emit(&[0xBA]);
    a.u32(entries);
    a.emit(&[0xB8]);
    a.u32(ENTRIES);
    a.label("empty");
    a.emit(&[0x83, 0x3A, 0x00]); // cmp dword [edx], 0
    a.jcc_rel8(0x74, "new");
    a.emit(&[0x83, 0xC2, 0x10]);
    a.emit(&[0x48]);
    a.jcc_rel8(0x75, "empty");
    a.emit(&[0xBA]);
    a.u32(entries); // table full: reuse the first entry
    a.jcc_rel8(0xEB, "new");
    a.label("found");
    a.emit(&[0x39, 0x5A, 0x04]); // cmp [edx+4], ebx
    a.jcc_rel8(0x74, "have");
    a.label("new");
    a.emit(&[0x89, 0x32]); // mov [edx], esi
    a.emit(&[0x89, 0x5A, 0x04]); // mov [edx+4], ebx
    a.emit(&[0xD9, 0x52, 0x08]); // fst dword [edx+8] (start = now)
    a.emit(&[0x52]); // push edx
    a.emit(&[0x89, 0xD9]); // mov ecx, ebx
    a.emit(&[0x8B, 0x01]); // mov eax, [ecx]
    a.emit(&[0xFF, 0x50, 0x60]); // call [eax+0x60] (length -> st0)
    a.emit(&[0x5A]); // pop edx
    a.emit(&[0xD9, 0x5A, 0x0C]); // fstp dword [edx+12] (st0 = now again)
    a.label("have");
    a.emit(&[0xD8, 0x62, 0x08]); // fsub dword [edx+8] (now - start)
    a.emit(&[0xD8, 0x5A, 0x0C]); // fcomp dword [edx+12] (vs length, pops)
    a.emit(&[0xDF, 0xE0, 0x9E]); // fnstsw ax; sahf
    a.jcc_rel8(0x72, "wait"); // elapsed < length: keep waiting
    a.emit(&[0xC7, 0x02, 0, 0, 0, 0]); // mov dword [edx], 0
    a.emit(&[0xC7, 0x42, 0x04, 0, 0, 0, 0]); // mov dword [edx+4], 0
    a.emit(&[0xF0, 0xFF, 0x05]);
    a.u32(base); // lock inc [ended]
    a.label("finish");
    a.emit(&[0x5B]); // pop ebx
    a.jmp_external(FINISH_VA);
    a.label("wait");
    a.emit(&[0x5B]); // pop ebx
    a.jmp_external(WAIT_VA);
    let code = a.finish();
    let mut page = vec![0u8; CODE_OFF as usize + code.len()];
    page[CODE_OFF as usize..].copy_from_slice(&code);
    (page, stub)
}

/// Returns the page address, or 0 if not installed.
#[cfg(windows)]
pub unsafe fn install(
    h_process: windows_sys::Win32::Foundation::HANDLE,
    write_fn: unsafe fn(windows_sys::Win32::Foundation::HANDLE, usize, &[u8], bool),
) -> usize {
    let base = unsafe {
        crate::trace::install_page_trampoline(
            h_process,
            write_fn,
            "SPEECH WAIT",
            HOOK_VA,
            HOOK_ORIG,
            ALLOC_SIZE,
            build_page,
        )
    };
    if base != 0 {
        crate::scct_log!("  [SPEECH WAIT] Co-op conversations end by the line's length, not local audio");
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn page_builds() {
        let (page, stub) = build_page(0x0700_0000);
        assert_eq!(stub, 0x0700_0000 + CODE_OFF);
        assert!(page.len() < ALLOC_SIZE);
        assert_eq!(&page[CODE_OFF as usize + 10..CODE_OFF as usize + 12], &[0x75, 0x0B]); // jnz over SP path
        if let Ok(p) = std::env::var("SPEECH_PAGE_DUMP") {
            std::fs::write(p, &page).unwrap();
        }
    }
}
