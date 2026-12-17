//! Controller rumble. Ported from Enhanced SCCT
//! (`src/features/controller_rumble.cpp`, MIT); the motors are driven by the launcher.
//!
//! The PC game keeps the console rumble code but never drives a motor:
//! - `IsInRumbleMode` (`0x10BBCC00`, vtable slot 178 of the player controller classes) is
//!   `xor al, al; ret`, so `APlayerController` never runs `ERumble.Update`. The on-disk switch
//!   (`patcher.rs`, `coop_rumble`) makes it `mov al, 1; ret`.
//! - `UWindowsViewport::UpdateRumble(light, heavy)` (vtable `0x111300D0` slot 25, at
//!   `0x11130134`) is an empty `ret 8`. At launch / attach this slot points at a tiny stub that
//!   only writes the two strengths into its own page (for the game's own window only).
//!
//! The launcher reads that page (`poll thread` below) and calls `XInputSetState` itself, from
//! its own process. Nothing inside the game loads or calls XInput: in test 6 the game loaded
//! `xinput1_4.dll` itself, which with Nucleus is XInput Plus plus Nucleus's controller proxy;
//! doing that in the middle of a mission start lined up with host crashes / freezes
//! (`splintercell3.exe+0x136694`, out-of-range key events) and was removed.
//!
//! Pad: the `[ControllerNumber] Controller1=` entry of `XInputPlus.ini` next to that game's exe
//! (written by Nucleus for each window), else pad 1. Strength curve: `RumbleStrength`.
//!
//! Lockstep safety: `ERumble` is a plain `Object`; `Update` only counts its own timers down.
//! No shared random numbers, no actor state. Motors are local output only, like sound.
//!
//! Page layout: `+0x00` sequence (bumped on every change), `+0x04` motors (heavy | light << 16,
//! 0..65535 each, as the game asked), `+0x08` viewport, `+0x40` 1.0f, `+0x44` 65535.0f,
//! code at `+0x50`.

#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::atomic::{AtomicU8, Ordering};

use crate::trace::AsmBuilder;

/// `IsInRumbleMode`: retail `xor al, al; ret` (patched on disk by the `coop_rumble` switch).
pub const RUMBLE_MODE_VA: u32 = 0x10BB_CC00;
pub const RUMBLE_MODE_ON: &[u8] = &[0xB0, 0x01, 0xC3];
/// `UWindowsViewport` vtable slot 25 (`UpdateRumble`) and its retail target (`ret 8`).
pub const UPDATE_RUMBLE_SLOT_VA: u32 = 0x1113_0134;
pub const UPDATE_RUMBLE_RETAIL_VA: u32 = 0x10CC_6C50;

pub const ALLOC_SIZE: usize = 0x1000;
const CODE_OFF: u32 = 0x50;

/// How strongly the motors follow the game's (small) strengths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RumbleStrength {
    /// As the game asks (weak on most pads).
    Normal,
    /// Clearly felt: 30% floor + 70% * sqrt(v).
    Strong,
    /// Any rumble at full power.
    Max,
}

impl RumbleStrength {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal (as the game asks)",
            Self::Strong => "Strong",
            Self::Max => "Max",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Strong => "Strong",
            Self::Max => "Max",
        }
    }
    fn from_key(k: &str) -> Self {
        match k.trim() {
            "Normal" => Self::Normal,
            "Max" => Self::Max,
            _ => Self::Strong,
        }
    }
    /// Motor speed for one game value (0..65535 in, 0..65535 out). Zero stays zero.
    pub fn apply(self, raw: u16) -> u16 {
        if raw == 0 {
            return 0;
        }
        let v = raw as f32 / 65535.0;
        let out = match self {
            Self::Normal => v,
            Self::Strong => (0.3 + 0.7 * v.sqrt()).min(1.0),
            Self::Max => 1.0,
        };
        (out * 65535.0) as u16
    }
}

static STRENGTH: AtomicU8 = AtomicU8::new(1);

pub fn set_strength(s: RumbleStrength) {
    STRENGTH.store(s as u8, Ordering::Relaxed);
}

pub fn strength() -> RumbleStrength {
    match STRENGTH.load(Ordering::Relaxed) {
        0 => RumbleStrength::Normal,
        2 => RumbleStrength::Max,
        _ => RumbleStrength::Strong,
    }
}

fn settings_path(game_root: &std::path::Path) -> std::path::PathBuf {
    crate::patcher::find_child_ci(game_root, "System").join("scct_rumble.ini")
}

pub fn load_strength(game_root: &std::path::Path) -> RumbleStrength {
    std::fs::read_to_string(settings_path(game_root))
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("RumbleStrength=").map(RumbleStrength::from_key)))
        .unwrap_or(RumbleStrength::Strong)
}

pub fn save_strength(game_root: &std::path::Path, s: RumbleStrength) {
    let _ = std::fs::write(
        settings_path(game_root),
        format!("; scct_coop_enhancer: controller rumble (launcher only)\r\n[Rumble]\r\nRumbleStrength={}\r\n", s.key()),
    );
}

/// Pad number (0-based) from `Controller1=` in an `XInputPlus.ini` (1-based there).
pub fn pad_from_xinputplus_ini(text: &str) -> Option<u32> {
    let mut in_section = false;
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_section = l.eq_ignore_ascii_case("[ControllerNumber]");
            continue;
        }
        if in_section && let Some(v) = l.strip_prefix("Controller1=") {
            let n: u32 = v.trim().parse().ok()?;
            return (1..=4).contains(&n).then(|| n - 1);
        }
    }
    None
}

pub fn build_page(base: u32) -> (Vec<u8>, u32) {
    let mut a = AsmBuilder::with_limit(base + CODE_OFF, ALLOC_SIZE - CODE_OFF as usize);
    let stub = a.cur_va();
    // thiscall: ecx = viewport, [esp+4] = light, [esp+8] = heavy, ret 8.
    a.emit(&[0x53]); // push ebx
    a.emit(&[0xA1]);
    a.u32(base + 0x08); // mov eax, [viewport]
    a.emit(&[0x85, 0xC0]); // test eax, eax
    a.jcc_rel8(0x75, "seen"); // jnz seen
    a.emit(&[0x89, 0x0D]);
    a.u32(base + 0x08); // mov [viewport], ecx
    a.jcc_rel8(0xEB, "go");
    a.label("seen");
    a.emit(&[0x39, 0xC8]); // cmp eax, ecx
    a.jcc_rel32(0x85, "done"); // another viewport: ignore
    a.label("go");
    a.emit(&[0x0F, 0x57, 0xC9]); // xorps xmm1, xmm1
    a.emit(&[0xF3, 0x0F, 0x10, 0x44, 0x24, 0x0C]); // movss xmm0, [esp+0xC] (heavy)
    scale(&mut a, base);
    a.emit(&[0xF3, 0x0F, 0x2C, 0xD8]); // cvttss2si ebx, xmm0
    a.emit(&[0xF3, 0x0F, 0x10, 0x44, 0x24, 0x08]); // movss xmm0, [esp+8] (light)
    scale(&mut a, base);
    a.emit(&[0xF3, 0x0F, 0x2C, 0xC0]); // cvttss2si eax, xmm0
    a.emit(&[0xC1, 0xE0, 0x10]); // shl eax, 16
    a.emit(&[0x81, 0xE3, 0xFF, 0xFF, 0x00, 0x00]); // and ebx, 0xFFFF
    a.emit(&[0x09, 0xC3]); // or ebx, eax
    a.emit(&[0x3B, 0x1D]);
    a.u32(base + 0x04); // cmp ebx, [motors]
    a.jcc_rel32(0x84, "done"); // unchanged
    a.emit(&[0x89, 0x1D]);
    a.u32(base + 0x04); // mov [motors], ebx
    a.emit(&[0xF0, 0xFF, 0x05]);
    a.u32(base); // lock inc [sequence]
    a.label("done");
    a.emit(&[0x5B, 0xC2, 0x08, 0x00]); // pop ebx; ret 8
    let code = a.finish();

    let mut page = vec![0u8; CODE_OFF as usize + code.len()];
    page[0x40..0x44].copy_from_slice(&1.0f32.to_le_bytes());
    page[0x44..0x48].copy_from_slice(&65535.0f32.to_le_bytes());
    page[CODE_OFF as usize..].copy_from_slice(&code);
    (page, stub)
}

/// xmm0 = clamp(xmm0, 0, 1) * 65535 (NaN -> 0). xmm1 must be 0.
fn scale(a: &mut AsmBuilder, base: u32) {
    a.emit(&[0xF3, 0x0F, 0x5F, 0xC1]); // maxss xmm0, xmm1
    a.emit(&[0xF3, 0x0F, 0x5D, 0x05]);
    a.u32(base + 0x40); // minss xmm0, [1.0]
    a.emit(&[0xF3, 0x0F, 0x59, 0x05]);
    a.u32(base + 0x44); // mulss xmm0, [65535.0]
}

/// Installs the stub when the exe's rumble switch is on, and starts driving the pad.
/// Returns the page address, or 0.
#[cfg(windows)]
pub unsafe fn install(
    h_process: windows_sys::Win32::Foundation::HANDLE,
    write_fn: unsafe fn(windows_sys::Win32::Foundation::HANDLE, usize, &[u8], bool),
) -> usize {
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAllocEx,
    };
    use windows_sys::Win32::System::Threading::GetProcessId;
    unsafe {
        let read = |va: u32, buf: &mut [u8]| {
            let mut n = 0usize;
            ReadProcessMemory(h_process, va as *const _, buf.as_mut_ptr() as *mut _, buf.len(), &mut n) != 0
                && n == buf.len()
        };
        let mut mode = [0u8; 3];
        if !read(RUMBLE_MODE_VA, &mut mode) || mode[..] != *RUMBLE_MODE_ON {
            return 0; // switch off (or unknown exe): leave the game as it is
        }
        let mut slot = [0u8; 4];
        if !read(UPDATE_RUMBLE_SLOT_VA, &mut slot) {
            crate::scct_log!("  [RUMBLE] Not installed: could not read the viewport rumble slot");
            return 0;
        }
        let cur = u32::from_le_bytes(slot);
        if cur != UPDATE_RUMBLE_RETAIL_VA {
            crate::scct_log!("  [RUMBLE] Already routed (slot -> 0x{:08X})", cur);
            return 0;
        }
        let alloc = VirtualAllocEx(h_process, std::ptr::null(), ALLOC_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if alloc.is_null() || alloc as usize > u32::MAX as usize {
            crate::scct_log!("  [RUMBLE] Not installed: could not allocate");
            return 0;
        }
        let base = alloc as usize;
        let (page, stub) = build_page(base as u32);
        write_fn(h_process, base, &page, false);
        write_fn(h_process, UPDATE_RUMBLE_SLOT_VA as usize, &stub.to_le_bytes(), true);
        let pid = GetProcessId(h_process);
        let pad = poll::pad_for_process(pid);
        poll::register(pid, base, pad);
        crate::scct_log!(
            "  [RUMBLE] Controller rumble on (from Enhanced SCCT): pad {}, strength {}",
            pad + 1,
            strength().label()
        );
        base
    }
}

#[cfg(windows)]
mod poll {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    struct Watched {
        base: usize,
        pad: u32,
        seq: u32,
        sent: u32,
    }

    static WATCHED: Mutex<Vec<(u32, Watched)>> = Mutex::new(Vec::new());
    static STARTED: OnceLock<()> = OnceLock::new();

    type SetState = unsafe extern "system" fn(u32, *const u16) -> u32;

    fn xinput_set_state() -> Option<SetState> {
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
        static F: OnceLock<Option<usize>> = OnceLock::new();
        let f = F.get_or_init(|| unsafe {
            for name in ["xinput1_4.dll", "xinput9_1_0.dll", "xinput1_3.dll"] {
                let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                let h = LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
                if !h.is_null()
                    && let Some(p) = GetProcAddress(h, c"XInputSetState".as_ptr() as *const u8)
                {
                    return Some(p as usize);
                }
            }
            None
        });
        f.map(|p| unsafe { std::mem::transmute::<usize, SetState>(p) })
    }

    pub fn pad_for_process(pid: u32) -> u32 {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return 0;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
            CloseHandle(h);
            if !ok {
                return 0;
            }
            let exe = std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
            exe.parent()
                .map(|d| crate::patcher::find_child_ci(d, "XInputPlus.ini"))
                .and_then(|p| std::fs::read(p).ok())
                .and_then(|b| super::pad_from_xinputplus_ini(&String::from_utf8_lossy(&b)))
                .unwrap_or(0)
        }
    }

    pub fn register(pid: u32, base: usize, pad: u32) {
        let mut w = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
        w.retain(|(p, _)| *p != pid);
        w.push((pid, Watched { base, pad, seq: u32::MAX, sent: 0 }));
        drop(w);
        STARTED.get_or_init(|| {
            std::thread::spawn(run);
        });
    }

    fn run() {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_VM_READ, PROCESS_SYNCHRONIZE, WaitForSingleObject};
        let mut handles: HashMap<u32, HANDLE> = HashMap::new();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(10));
            let Some(set_state) = xinput_set_state() else { continue };
            let strength = super::strength();
            let mut w = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
            w.retain_mut(|(pid, s)| unsafe {
                let h = *handles.entry(*pid).or_insert_with(|| OpenProcess(PROCESS_VM_READ | PROCESS_SYNCHRONIZE, 0, *pid));
                let alive = !h.is_null() && WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
                let mut cur = [0u32; 2];
                let mut n = 0usize;
                let read = alive
                    && ReadProcessMemory(h, s.base as *const _, cur.as_mut_ptr() as *mut _, 8, &mut n) != 0
                    && n == 8;
                if !read {
                    // Game closed: stop the motors, forget it.
                    let off = [0u16; 2];
                    set_state(s.pad, off.as_ptr());
                    if !h.is_null() {
                        CloseHandle(h);
                    }
                    handles.remove(pid);
                    return false;
                }
                let raw = cur[1];
                let motors = (strength.apply(raw as u16) as u32) | ((strength.apply((raw >> 16) as u16) as u32) << 16);
                if cur[0] != s.seq || motors != s.sent {
                    let v = [(motors & 0xFFFF) as u16, (motors >> 16) as u16];
                    set_state(s.pad, v.as_ptr());
                    s.seq = cur[0];
                    s.sent = motors;
                }
                true
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_layout_and_stub_shape() {
        let base = 0x0700_0000u32;
        let (page, stub) = build_page(base);
        assert_eq!(stub, base + CODE_OFF);
        assert_eq!(f32::from_le_bytes(page[0x44..0x48].try_into().unwrap()), 65535.0);
        let code = &page[CODE_OFF as usize..];
        assert_eq!(code[0], 0x53); // push ebx
        assert_eq!(&code[code.len() - 4..], &[0x5B, 0xC2, 0x08, 0x00]); // pop ebx; ret 8
        // No calls at all: the game never loads or calls XInput.
        assert!(!code.windows(2).any(|w| w == [0xFF, 0x15] || w == [0xFF, 0xD0]));
        assert!(!code.contains(&0xE8));
        if let Ok(p) = std::env::var("RUMBLE_PAGE_DUMP") {
            std::fs::write(p, &page).unwrap();
        }
    }

    #[test]
    fn strength_curve_and_pad() {
        assert_eq!(RumbleStrength::Strong.apply(0), 0);
        assert_eq!(RumbleStrength::Max.apply(0), 0);
        assert_eq!(RumbleStrength::Normal.apply(4000), 4000);
        assert!(RumbleStrength::Strong.apply((0.06 * 65535.0) as u16) > 30000); // a shot is felt
        assert_eq!(RumbleStrength::Strong.apply(65535), 65535);
        assert_eq!(RumbleStrength::Max.apply(1), 65535);
        let ini = "[General]\r\nx=1\r\n[ControllerNumber]\r\nController1=2\r\nController2=1\r\n";
        assert_eq!(pad_from_xinputplus_ini(ini), Some(1));
        assert_eq!(pad_from_xinputplus_ini("[ControllerNumber]\nController1=9\n"), None);
        assert_eq!(pad_from_xinputplus_ini("Controller1=2"), None);
        assert_eq!(RumbleStrength::from_key("Max"), RumbleStrength::Max);
        assert_eq!(RumbleStrength::from_key("?"), RumbleStrength::Strong);
    }
}
