//! Fix (Nucleus split-screen): the mission-load freeze where one window gets in-game with
//! soldiers in T-pose and the other stays halfway through its loading screen until the first one
//! is closed.
//!
//! Cause (frozen-window report, 2026-12-17): the stuck window's main thread was inside
//! `SetWindowPos(hwnd, HWND_TOPMOST, ...)` called from the window procedure of the `d3d9.dll`
//! window wrapper that Nucleus uses (`d3d9.ini`: `ForceWindowedMode=1`, `AlwaysOnTop=1`).
//! With two game windows that both force themselves on top, a window's z-order change waits for
//! the other window's thread; during a level load the two co-op windows also wait for each other,
//! so neither moves on. Closing one releases the other at once.
//!
//! The wrapper keeps its `AlwaysOnTop` setting in one byte; its window procedure checks it
//! (`cmp byte [flag], 0`) before every forced `SetWindowPos(HWND_TOPMOST)`. At launch / attach
//! this finds that check by its code bytes and sets the byte to 0 in that game window only:
//! the windows stop forcing themselves on top while running. Nothing on disk changes. If the
//! wrapper is not there, or the code does not match, nothing is done.

#![cfg_attr(not(windows), allow(dead_code))]

/// `cmp byte [flag], 0; je +n; push -0x14; push esi; call [GetWindowLongA]; test al, 8; jne +n;
///  push 0x13; push 0; push 0; push 0; push 0; push -1 (HWND_TOPMOST); push esi; call [SetWindowPos]`
fn matches_at(code: &[u8], i: usize) -> Option<u32> {
    let p: &[Option<u8>] = &[
        Some(0x80), Some(0x3D), None, None, None, None, Some(0x00), Some(0x74), None, Some(0x6A), Some(0xEC),
        Some(0x56), Some(0xFF), Some(0x15), None, None, None, None, Some(0xA8), Some(0x08), Some(0x75), None,
        Some(0x6A), Some(0x13), Some(0x6A), Some(0x00), Some(0x6A), Some(0x00), Some(0x6A), Some(0x00), Some(0x6A),
        Some(0x00), Some(0x6A), Some(0xFF), Some(0x56), Some(0xFF), Some(0x15),
    ];
    if i + p.len() > code.len() {
        return None;
    }
    for (k, b) in p.iter().enumerate() {
        if let Some(b) = b
            && code[i + k] != *b
        {
            return None;
        }
    }
    Some(u32::from_le_bytes(code[i + 2..i + 6].try_into().ok()?))
}

/// The address of the wrapper's `AlwaysOnTop` byte, if every forced-topmost check in `image`
/// (loaded at `base`) uses the same one inside the module.
pub fn find_topmost_flag(image: &[u8], base: u32) -> Option<u32> {
    let mut flag = None;
    for i in 0..image.len() {
        if let Some(f) = matches_at(image, i) {
            if f < base || f >= base + image.len() as u32 {
                return None;
            }
            match flag {
                None => flag = Some(f),
                Some(g) if g != f => return None,
                _ => {}
            }
        }
    }
    flag
}

#[cfg(windows)]
pub unsafe fn install(
    h_process: windows_sys::Win32::Foundation::HANDLE,
    write_fn: unsafe fn(windows_sys::Win32::Foundation::HANDLE, usize, &[u8], bool),
) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    use windows_sys::Win32::System::Threading::GetProcessId;
    unsafe {
        let pid = GetProcessId(h_process);
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut found = None;
        let mut me: MODULEENTRY32W = std::mem::zeroed();
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut ok = Module32FirstW(snap, &mut me);
        while ok != 0 {
            let len = me.szModule.iter().position(|&c| c == 0).unwrap_or(0);
            let name = String::from_utf16_lossy(&me.szModule[..len]);
            let base = me.modBaseAddr as usize;
            if name.eq_ignore_ascii_case("d3d9.dll") && base <= u32::MAX as usize && me.modBaseSize < 0x0100_0000 {
                // Read page by page (some pages may not be readable).
                let size = me.modBaseSize as usize;
                let mut image = vec![0u8; size];
                let mut off = 0;
                while off < size {
                    let n = 0x1000.min(size - off);
                    let mut r = 0usize;
                    ReadProcessMemory(h_process, (base + off) as *const _, image[off..].as_mut_ptr() as *mut _, n, &mut r);
                    off += n;
                }
                if let Some(flag) = find_topmost_flag(&image, base as u32) {
                    found = Some((flag, image[(flag - base as u32) as usize]));
                }
            }
            ok = Module32NextW(snap, &mut me);
        }
        CloseHandle(snap);
        match found {
            Some((flag, cur)) => {
                if cur != 0 {
                    write_fn(h_process, flag as usize, &[0u8], true);
                }
                crate::scct_log!(
                    "  [WINDOW FIX] Nucleus window wrapper: 'always on top' forcing turned off in this window (was {})",
                    cur
                );
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_flag_and_rejects_mismatch() {
        let base = 0x1000_0000u32;
        let mut img = vec![0xCCu8; 0x200];
        let site = |flag: u32| {
            let mut v = vec![0x80, 0x3D];
            v.extend_from_slice(&flag.to_le_bytes());
            v.extend_from_slice(&[0x00, 0x74, 0x20, 0x6A, 0xEC, 0x56, 0xFF, 0x15, 1, 2, 3, 4, 0xA8, 0x08, 0x75, 0x13]);
            v.extend_from_slice(&[0x6A, 0x13, 0x6A, 0, 0x6A, 0, 0x6A, 0, 0x6A, 0, 0x6A, 0xFF, 0x56, 0xFF, 0x15]);
            v
        };
        let a = site(base + 0x1F0);
        img[0x10..0x10 + a.len()].copy_from_slice(&a);
        img[0x80..0x80 + a.len()].copy_from_slice(&a);
        assert_eq!(find_topmost_flag(&img, base), Some(base + 0x1F0));
        let b = site(base + 0x1F4);
        img[0x100..0x100 + b.len()].copy_from_slice(&b);
        assert_eq!(find_topmost_flag(&img, base), None); // two different bytes: do nothing
        assert_eq!(find_topmost_flag(&vec![0u8; 0x100], base), None);
    }
}
