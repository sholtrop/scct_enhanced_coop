//! Diagnostic: "frozen window" report. Changes nothing in the game.
//!
//! When a co-op window stops advancing (lockstep step unchanged for `STALL_SECS` while a co-op
//! session is active), the launcher writes `System/scct_stall_report_<n>_pid<pid>.txt` for every
//! attached window: the sync state, and for each thread its `Eip` and the return addresses found
//! on its stack, named as `module+offset`. That shows what a stuck window is waiting on (a file,
//! the network, audio, another thread) and where in the game.
//!
//! Each thread is suspended only for the moment its registers and 32 KB of stack are read.

#![cfg_attr(not(windows), allow(dead_code))]

#[allow(unused_imports)]
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub const STALL_SECS: u64 = 15;
const VA_GENGINE: u32 = 0x111F_5554;
const VA_SYNC_ENGINE: u32 = 0x111F_55A4;
const STACK_BYTES: usize = 32 * 1024;
const MAX_FRAMES: usize = 48;

#[derive(Clone, Debug)]
pub struct Module {
    pub name: String,
    pub base: u32,
    pub size: u32,
}

/// `module+0xOFF` for an address, if it lies in a module.
pub fn name_addr(mods: &[Module], a: u32) -> Option<String> {
    mods.iter()
        .find(|m| a >= m.base && a < m.base.wrapping_add(m.size))
        .map(|m| format!("{}+0x{:X}", m.name, a - m.base))
}

/// Return-address candidates: dwords on the stack that point into a module, newest first.
pub fn scan_stack(mods: &[Module], stack: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for c in stack.chunks_exact(4) {
        let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        if let Some(n) = name_addr(mods, v) {
            if out.last() != Some(&n) {
                out.push(n);
            }
            if out.len() >= MAX_FRAMES {
                break;
            }
        }
    }
    out
}

pub fn report_path(game_root: &Path, slot: usize, pid: u32) -> PathBuf {
    crate::patcher::find_child_ci(game_root, "System").join(format!("scct_stall_report_{}_pid{}.txt", slot + 1, pid))
}

/// Reads the lockstep step of a game window, if a co-op session is running in it.
#[cfg(windows)]
pub fn coop_step(pid: u32) -> Option<u32> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_VM_READ};
    unsafe {
        let h = OpenProcess(PROCESS_VM_READ, 0, pid);
        if h.is_null() {
            return None;
        }
        let r = (|| {
            let ge = read_u32(h, VA_GENGINE)?;
            if ge == 0 || read_u32(h, ge + 0xA8)? != 1 {
                return None; // not in a co-op session
            }
            let se = read_u32(h, VA_SYNC_ENGINE)?;
            if se == 0 {
                return None;
            }
            read_u32(h, se + 0x5C)
        })();
        CloseHandle(h);
        r
    }
}

#[cfg(windows)]
unsafe fn read_u32(h: windows_sys::Win32::Foundation::HANDLE, va: u32) -> Option<u32> {
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    let mut v = 0u32;
    let mut n = 0usize;
    let ok = unsafe { ReadProcessMemory(h, va as usize as *const _, &mut v as *mut u32 as *mut _, 4, &mut n) };
    (ok != 0 && n == 4).then_some(v)
}

#[cfg(windows)]
fn modules(pid: u32) -> Vec<Module> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut me: MODULEENTRY32W = std::mem::zeroed();
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut ok = Module32FirstW(snap, &mut me);
        while ok != 0 {
            let base = me.modBaseAddr as usize;
            if base <= u32::MAX as usize {
                let len = me.szModule.iter().position(|&c| c == 0).unwrap_or(me.szModule.len());
                out.push(Module {
                    name: String::from_utf16_lossy(&me.szModule[..len]),
                    base: base as u32,
                    size: me.modBaseSize,
                });
            }
            ok = Module32NextW(snap, &mut me);
        }
        CloseHandle(snap);
    }
    out
}

/// Writes the report for one window. Returns the file written.
#[cfg(windows)]
pub fn write_report(game_root: &Path, slot: usize, pid: u32, reason: &str) -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        ReadProcessMemory, WOW64_CONTEXT, WOW64_CONTEXT_CONTROL, WOW64_CONTEXT_INTEGER, Wow64GetThreadContext,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenThread, PROCESS_VM_READ, ResumeThread, THREAD_GET_CONTEXT, THREAD_SUSPEND_RESUME,
        Wow64SuspendThread,
    };

    let mods = modules(pid);
    let mut s = String::new();
    let _ = writeln!(s, "SCCT CO-OP ENHANCER - FROZEN WINDOW REPORT (Instance #{}, PID {})", slot + 1, pid);
    let _ = writeln!(s, "Reason: {}", reason);
    let _ = writeln!(s, "Co-op step: {:?}", coop_step(pid));
    let _ = writeln!(s, "Stack bytes read per thread: up to {}", STACK_BYTES);
    let _ = writeln!(s, "Modules: {}", mods.len());
    for m in &mods {
        let _ = writeln!(s, "  0x{:08X} {:>9} {}", m.base, m.size, m.name);
    }
    unsafe {
        let hp = OpenProcess(PROCESS_VM_READ, 0, pid);
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE || hp.is_null() {
            let _ = writeln!(s, "Could not read the threads.");
        } else {
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut ok = Thread32First(snap, &mut te);
            let mut first_thread = true;
            while ok != 0 {
                if te.th32OwnerProcessID == pid {
                    let ht = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, 0, te.th32ThreadID);
                    if !ht.is_null() {
                        let mut ctx: WOW64_CONTEXT = std::mem::zeroed();
                        ctx.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER;
                        let suspended = Wow64SuspendThread(ht) != u32::MAX;
                        let got = Wow64GetThreadContext(ht, &mut ctx) != 0;
                        // Read page by page: the stack ends at its top, so one 32 KB read near the
                        // top of the stack (e.g. the main thread) fails as a whole.
                        let mut stack = vec![0u8; STACK_BYTES];
                        let mut n = 0usize;
                        if got {
                            let mut addr = ctx.Esp as usize;
                            while n < STACK_BYTES {
                                let chunk = (0x1000 - (addr & 0xFFF)).min(STACK_BYTES - n);
                                let mut r = 0usize;
                                if ReadProcessMemory(hp, addr as *const _, stack[n..].as_mut_ptr() as *mut _, chunk, &mut r) == 0
                                    || r != chunk
                                {
                                    break;
                                }
                                n += chunk;
                                addr += chunk;
                            }
                        }
                        if suspended {
                            ResumeThread(ht);
                        }
                        CloseHandle(ht);
                        let _ = writeln!(s, "\nThread {} (priority {}){}", te.th32ThreadID, te.tpBasePri, if first_thread { " MAIN" } else { "" });
                        first_thread = false;
                        if got {
                            let _ = writeln!(
                                s,
                                "  EIP 0x{:08X} {}  ESP 0x{:08X}  EAX {:08X} ECX {:08X} EDX {:08X} EBX {:08X} ESI {:08X} EDI {:08X}",
                                ctx.Eip,
                                name_addr(&mods, ctx.Eip).unwrap_or_default(),
                                ctx.Esp,
                                ctx.Eax,
                                ctx.Ecx,
                                ctx.Edx,
                                ctx.Ebx,
                                ctx.Esi,
                                ctx.Edi
                            );
                            for f in scan_stack(&mods, &stack[..n.min(STACK_BYTES) / 4 * 4]) {
                                let _ = writeln!(s, "    {}", f);
                            }
                        } else {
                            let _ = writeln!(s, "  (no context)");
                        }
                    }
                }
                ok = Thread32Next(snap, &mut te);
            }
            CloseHandle(snap);
        }
        if !hp.is_null() {
            CloseHandle(hp);
        }
    }
    let path = report_path(game_root, slot, pid);
    std::fs::write(&path, s.replace('\n', "\r\n")).ok()?;
    Some(path)
}

#[cfg(not(windows))]
pub fn coop_step(_pid: u32) -> Option<u32> {
    None
}

#[cfg(not(windows))]
pub fn write_report(_game_root: &Path, _slot: usize, _pid: u32, _reason: &str) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_and_scan() {
        let mods = vec![
            Module { name: "splintercell3.exe".into(), base: 0x1090_0000, size: 0x9A_9000 },
            Module { name: "ws2_32.dll".into(), base: 0x7700_0000, size: 0x6_0000 },
        ];
        assert_eq!(name_addr(&mods, 0x10A3_6694).as_deref(), Some("splintercell3.exe+0x136694"));
        assert_eq!(name_addr(&mods, 0x5000_0000), None);
        let mut st = Vec::new();
        for v in [0x1234u32, 0x7700_1000, 0x7700_1000, 0x10B9_8799, 0] {
            st.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(scan_stack(&mods, &st), vec!["ws2_32.dll+0x1000".to_string(), "splintercell3.exe+0x298799".to_string()]);
    }
}
