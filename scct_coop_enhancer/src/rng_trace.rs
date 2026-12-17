//! Diagnostic: records who draws from the lockstep RNG.
//!
//! Hooks `appRand` (`0x10CCAC00`) and `appFrand` (`0x10CCAC40`), which advance the synced
//! `MT19937` stream (`slot=5`). Each call appends `(simulation step, caller return address)`
//! to a ring buffer in the game process. On a desync, the launcher writes the records around
//! the first mismatch to `System/scct_rng_trace*.txt`. Comparing Host and Guest files shows
//! the first call one peer made and the other did not.
//!
//! The hooks only read registers and write to their own buffer; they do not change what the
//! game computes.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::trace::AsmBuilder;

pub const RNG_MAGIC: u32 = 0x3147_4E52; // "RNG1"
/// 262,144 records (2 MB). Was 4M records (32 MB): far too much address space for a game that
/// is not large-address-aware (2 GB limit); a mission draws only a few numbers per step.
pub const RNG_CAPACITY: u32 = 1 << 18; // records; must be a power of two
pub const RNG_RECORD_SIZE: usize = 8;
pub const RNG_HDR_WRITE_IDX_OFF: usize = 0x04;
pub const RNG_HDR_CAPACITY_OFF: usize = 0x08;
pub const RNG_CODE_OFF: usize = 0x40;
pub const RNG_CODE_LIMIT: usize = 0x200;
pub const RNG_RECORDS_OFF: usize = 0x1000;
pub const RNG_ALLOC_SIZE: usize = RNG_RECORDS_OFF + RNG_CAPACITY as usize * RNG_RECORD_SIZE;

/// The trace header keeps the RNG buffer address here (unused by the trace stubs).
pub const TRACE_HDR_RNG_BUF_OFF: usize = 0x90;

/// Steps of history kept before the first mismatch.
pub const RNG_STEPS_BEFORE_MISMATCH: i32 = 300;

const VA_RNG_PROVIDER: u32 = 0x10CC_CBE0;

pub const HOOK_APPRAND_VA: u32 = 0x10CC_AC00;
pub const HOOK_APPRAND_ORIG: &[u8] = &[0xE8, 0xDB, 0x1F, 0x00, 0x00]; // call 0x10CCCBE0
const HOOK_APPRAND_RESUME_VA: u32 = 0x10CC_AC05;

pub const HOOK_APPFRAND_VA: u32 = 0x10CC_AC40;
pub const HOOK_APPFRAND_ORIG: &[u8] = &[0x51, 0xE8, 0x9A, 0x1F, 0x00, 0x00]; // push ecx; call 0x10CCCBE0
const HOOK_APPFRAND_RESUME_VA: u32 = 0x10CC_AC46;

pub struct RngHookOffsets {
    pub stub_apprand_va: u32,
    pub stub_appfrand_va: u32,
}

/// Records `(step, [esp+0x10])` with all registers and flags preserved.
/// Entry stack after `pushfd; push eax; push ecx; push edx` puts the caller at `[esp+0x10]`.
fn emit_record(a: &mut AsmBuilder, base_va: u32, skip_label: &'static str) {
    a.emit(&[0x9C, 0x50, 0x51, 0x52]); // pushfd; push eax; push ecx; push edx
    a.emit(&[0x8B, 0x0D]);
    a.u32(crate::trace::VA_SYNC_ENGINE); // mov ecx, [SyncEngine]
    a.u8(0xB8);
    a.u32(0xFFFF_FFFF); // mov eax, -1
    a.emit(&[0x85, 0xC9]); // test ecx, ecx
    a.jcc_rel8(0x74, skip_label); // jz (keep step = -1)
    a.emit(&[0x8B, 0x41, 0x5C]); // mov eax, [ecx+0x5C] (step)
    a.label(skip_label);
    a.emit(&[0x8B, 0x54, 0x24, 0x10]); // mov edx, [esp+0x10] (caller)
    a.u8(0xB9);
    a.u32(1); // mov ecx, 1
    a.emit(&[0xF0, 0x0F, 0xC1, 0x0D]);
    a.u32(base_va + RNG_HDR_WRITE_IDX_OFF as u32); // lock xadd [write_idx], ecx
    a.emit(&[0x81, 0xE1]);
    a.u32(RNG_CAPACITY - 1); // and ecx, capacity-1
    a.emit(&[0xC1, 0xE1, 0x03]); // shl ecx, 3
    a.emit(&[0x89, 0x81]);
    a.u32(base_va + RNG_RECORDS_OFF as u32); // mov [records+ecx], eax
    a.emit(&[0x89, 0x91]);
    a.u32(base_va + RNG_RECORDS_OFF as u32 + 4); // mov [records+ecx+4], edx
    a.emit(&[0x5A, 0x59, 0x58, 0x9D]); // pop edx; pop ecx; pop eax; popfd
}

/// Header and stubs (`RNG_RECORDS_OFF` bytes); records start zeroed from `VirtualAllocEx`.
pub fn build_rng_page(base_va: u32) -> (Vec<u8>, RngHookOffsets) {
    let mut a = AsmBuilder::with_limit(base_va + RNG_CODE_OFF as u32, RNG_CODE_LIMIT);

    let stub_apprand_va = a.cur_va();
    emit_record(&mut a, base_va, "rand_step_done");
    a.call_external(VA_RNG_PROVIDER);
    a.jmp_external(HOOK_APPRAND_RESUME_VA);

    let stub_appfrand_va = a.cur_va();
    emit_record(&mut a, base_va, "frand_step_done");
    a.u8(0x51); // push ecx
    a.call_external(VA_RNG_PROVIDER);
    a.jmp_external(HOOK_APPFRAND_RESUME_VA);

    let code = a.finish();
    let mut page = vec![0u8; RNG_RECORDS_OFF];
    page[0..4].copy_from_slice(&RNG_MAGIC.to_le_bytes());
    page[RNG_HDR_CAPACITY_OFF..RNG_HDR_CAPACITY_OFF + 4].copy_from_slice(&RNG_CAPACITY.to_le_bytes());
    page[RNG_CODE_OFF..RNG_CODE_OFF + code.len()].copy_from_slice(&code);
    (
        page,
        RngHookOffsets {
            stub_apprand_va,
            stub_appfrand_va,
        },
    )
}

/// Walks back from the newest record and keeps every record from step `lo_step` onward,
/// stopping at the first older step (a level reload restarts step numbers).
/// `read` fills a buffer from process memory at an address and returns false on failure.
pub fn collect_records(
    read: impl Fn(usize, &mut [u8]) -> bool,
    base_va: usize,
    lo_step: i32,
) -> Vec<(i32, u32)> {
    let mut hdr = [0u8; 12];
    if !read(base_va, &mut hdr) || u32::from_le_bytes(hdr[0..4].try_into().unwrap()) != RNG_MAGIC {
        return Vec::new();
    }
    let written = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as u64;
    let available = written.min(RNG_CAPACITY as u64);
    let mut out = Vec::new();
    const CHUNK: u64 = 4096;
    let mut done = 0u64;
    let mut newer_step = i32::MAX;
    'outer: while done < available {
        let n = CHUNK.min(available - done);
        // Records [written-done-n, written-done) in logical order.
        let first = written - done - n;
        let mut buf = vec![0u8; n as usize * RNG_RECORD_SIZE];
        for i in 0..n {
            let slot = ((first + i) % RNG_CAPACITY as u64) as usize;
            let va = base_va + RNG_RECORDS_OFF + slot * RNG_RECORD_SIZE;
            let off = i as usize * RNG_RECORD_SIZE;
            if !read(va, &mut buf[off..off + RNG_RECORD_SIZE]) {
                break 'outer;
            }
        }
        for i in (0..n as usize).rev() {
            let r = &buf[i * RNG_RECORD_SIZE..(i + 1) * RNG_RECORD_SIZE];
            let step = i32::from_le_bytes(r[0..4].try_into().unwrap());
            // Older than wanted, or a higher step seen going backwards: an earlier session.
            if step < lo_step || step > newer_step {
                break 'outer;
            }
            newer_step = step;
            out.push((step, u32::from_le_bytes(r[4..8].try_into().unwrap())));
        }
        done += n;
    }
    out.reverse();
    out
}

pub fn format_records(header: &[String], records: &[(i32, u32)]) -> String {
    let mut s = String::new();
    for line in header {
        s.push_str(line);
        s.push_str("\r\n");
    }
    s.push_str("step\tcaller\r\n");
    for (step, caller) in records {
        s.push_str(&format!("{}\t0x{:08X}\r\n", step, caller));
    }
    s
}

#[cfg(windows)]
pub unsafe fn install_rng_trace(
    h_process: windows_sys::Win32::Foundation::HANDLE,
    write_fn: unsafe fn(windows_sys::Win32::Foundation::HANDLE, usize, &[u8], bool),
) -> usize {
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAllocEx, VirtualFreeEx,
    };

    unsafe {
        let sites = [
            (HOOK_APPRAND_VA, HOOK_APPRAND_ORIG, "appRand"),
            (HOOK_APPFRAND_VA, HOOK_APPFRAND_ORIG, "appFrand"),
        ];
        for (va, orig, label) in sites {
            let mut cur = [0u8; 8];
            let mut nread = 0usize;
            let ok = ReadProcessMemory(h_process, va as *const _, cur.as_mut_ptr() as *mut _, orig.len(), &mut nread);
            if ok == 0 || nread != orig.len() || &cur[..orig.len()] != orig {
                crate::scct_log!(
                    "  [RNG TRACE] Not installed: {} @ 0x{:08X} has unexpected bytes {:02X?}",
                    label,
                    va,
                    &cur[..orig.len()]
                );
                return 0;
            }
        }

        let alloc = VirtualAllocEx(h_process, std::ptr::null(), RNG_ALLOC_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if alloc.is_null() || alloc as usize > u32::MAX as usize {
            if !alloc.is_null() {
                VirtualFreeEx(h_process, alloc, 0, MEM_RELEASE);
            }
            crate::scct_log!("  [RNG TRACE] Not installed: could not allocate the buffer");
            return 0;
        }
        let base_va = alloc as usize;
        let (page, offs) = build_rng_page(base_va as u32);
        write_fn(h_process, base_va, &page, false);
        write_fn(h_process, HOOK_APPRAND_VA as usize, &crate::net::make_jmp(HOOK_APPRAND_VA, offs.stub_apprand_va, HOOK_APPRAND_ORIG.len()), true);
        write_fn(h_process, HOOK_APPFRAND_VA as usize, &crate::net::make_jmp(HOOK_APPFRAND_VA, offs.stub_appfrand_va, HOOK_APPFRAND_ORIG.len()), true);
        crate::scct_log!("  [RNG TRACE] Recording appRand/appFrand callers (buffer @ 0x{:08X})", base_va);
        base_va
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stubs_fit_and_jump_back_to_the_right_place() {
        let base = 0x0600_0000u32;
        let (page, offs) = build_rng_page(base);
        assert_eq!(page.len(), RNG_RECORDS_OFF);
        assert_eq!(u32::from_le_bytes(page[0..4].try_into().unwrap()), RNG_MAGIC);
        assert!(offs.stub_appfrand_va > offs.stub_apprand_va);

        // Each stub ends with a rel32 jmp back to the instruction after the patched bytes.
        let jmp_target = |stub_end: usize| {
            let o = stub_end - 5;
            assert_eq!(page[o], 0xE9);
            let rel = i32::from_le_bytes(page[o + 1..o + 5].try_into().unwrap());
            (base as i64 + stub_end as i64 + rel as i64) as u32
        };
        let frand_off = (offs.stub_appfrand_va - base) as usize;
        assert_eq!(jmp_target(frand_off), HOOK_APPRAND_RESUME_VA);

        // The provider call keeps its absolute target after being moved.
        let call_off = frand_off - 10;
        assert_eq!(page[call_off], 0xE8);
        let rel = i32::from_le_bytes(page[call_off + 1..call_off + 5].try_into().unwrap());
        assert_eq!((base as i64 + call_off as i64 + 5 + rel as i64) as u32, VA_RNG_PROVIDER);
    }

    #[test]
    fn original_bytes_match_the_provider_calls() {
        let rel = |site: u32, orig: &[u8], at: usize| {
            let r = i32::from_le_bytes(orig[at + 1..at + 5].try_into().unwrap());
            (site as i64 + at as i64 + 5 + r as i64) as u32
        };
        assert_eq!(rel(HOOK_APPRAND_VA, HOOK_APPRAND_ORIG, 0), VA_RNG_PROVIDER);
        assert_eq!(rel(HOOK_APPFRAND_VA, HOOK_APPFRAND_ORIG, 1), VA_RNG_PROVIDER);
    }

    #[test]
    fn collect_keeps_newest_session_from_lo_step() {
        let base = 0x1000usize;
        // Old session steps 900..=901, then a reload restarting at 1..=5.
        let recs: Vec<(i32, u32)> = vec![(900, 1), (901, 2), (1, 3), (2, 4), (3, 5), (4, 6), (5, 7)];
        let mut mem = vec![0u8; RNG_RECORDS_OFF + recs.len() * RNG_RECORD_SIZE];
        mem[0..4].copy_from_slice(&RNG_MAGIC.to_le_bytes());
        mem[4..8].copy_from_slice(&(recs.len() as u32).to_le_bytes());
        for (i, (s, c)) in recs.iter().enumerate() {
            let o = RNG_RECORDS_OFF + i * RNG_RECORD_SIZE;
            mem[o..o + 4].copy_from_slice(&s.to_le_bytes());
            mem[o + 4..o + 8].copy_from_slice(&c.to_le_bytes());
        }
        let read = |va: usize, out: &mut [u8]| {
            let o = va - base;
            if o + out.len() > mem.len() {
                return false;
            }
            out.copy_from_slice(&mem[o..o + out.len()]);
            true
        };
        assert_eq!(collect_records(read, base, 3), vec![(3, 5), (4, 6), (5, 7)]);
        assert_eq!(collect_records(read, base, 1).len(), 5);
    }
}
