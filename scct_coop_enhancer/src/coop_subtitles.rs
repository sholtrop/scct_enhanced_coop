//! Subtitles for interrogations and other voice lines that the game plays without text.
//!
//! Scripts play these lines with `EPattern.Talk(Sound, ...)` (native 1408, `0x10B98800`), which
//! calls the same speech core as `Speech(Text, Sound, ...)` (`0x10B98040`), but with an empty
//! text (`L""` at `0x110B7B38`). The core shows a non-empty text in each player's message box
//! (`0x10C29D50`, the box Lambert's lines use) and skips it when the text is empty.
//!
//! The game's text files still hold these lines (`Localization\P_<map>.int`, section = pattern
//! class, `Speech_NNNNL`). `subtitle_map.rs` pairs each voice line with its key (generated from
//! the scripts, see `research/subtitles`). At launch / attach the launcher reads the texts from
//! the player's own files (loose file first, then `dynamic-pc.umd`) and installs a stub at
//! `0x10B988E3` (`push L""`): it looks the sound's name up in a hash table and pushes the text
//! instead of `L""`. Lines without a safe match keep no subtitle, exactly as before.
//!
//! Co-op: the text only adds an entry to each player's message box (display list, no shared
//! random numbers, no actor state). Both players should still use the same setting.
//!
//! Page layout: `+0x00` lines shown (counter), `+0x10` code, then the table
//! (`hash u32, name VA, text VA` per slot), then the ANSI names and UTF-16 texts.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use crate::trace::AsmBuilder;

pub const HOOK_VA: u32 = 0x10B9_88E3;
pub const HOOK_ORIG: &[u8] = &[0x68, 0x38, 0x7B, 0x0B, 0x11]; // push L"" (Talk's empty text)
const RESUME_VA: u32 = 0x10B9_88E8;
#[allow(dead_code)] // used by the tests
const EMPTY_WSTR_VA: u32 = 0x110B_7B38;
const GNAMES_VA: u32 = 0x1130_DFC0;
const GNAMES_COUNT_VA: u32 = 0x1130_DFC4;
const CODE_OFF: u32 = 0x10;
const CODE_LIMIT: usize = 0x1F0;
const TABLE_OFF: u32 = 0x200;

/// Texts prepared by the launcher for the next launch / attach (empty: not installed).
static PREPARED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
static PREPARED_ROOT: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

pub fn set_prepared(lines: Vec<(String, String)>) {
    *PREPARED.lock().unwrap_or_else(|e| e.into_inner()) = lines;
}

pub fn clear_prepared() {
    *PREPARED_ROOT.lock().unwrap_or_else(|e| e.into_inner()) = None;
    set_prepared(Vec::new());
}

pub fn ensure_prepared_from_game(game_root: &Path) {
    {
        let root_guard = PREPARED_ROOT.lock().unwrap_or_else(|e| e.into_inner());
        let lines_guard = PREPARED.lock().unwrap_or_else(|e| e.into_inner());
        if root_guard.as_deref() == Some(game_root) && !lines_guard.is_empty() {
            return;
        }
    }
    let lines = collect_lines_from_game(game_root);
    *PREPARED_ROOT.lock().unwrap_or_else(|e| e.into_inner()) = Some(game_root.to_path_buf());
    set_prepared(lines);
}

fn fnv1a(s: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in s {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// `-DisSol_Paul- Hey` -> `DISSOL_PAUL - Hey`, the way the game writes its displayed lines.
pub fn tidy_text(t: &str) -> String {
    let t = t.trim();
    if let Some(rest) = t.strip_prefix('-')
        && let Some(end) = rest.find('-')
    {
        let name = rest[..end].trim();
        let body = rest[end + 1..].trim_start();
        if !name.is_empty() && name.len() <= 24 && !name.contains(' ') {
            return format!("{} - {}", short_name(name), body);
        }
    }
    // `Capt_Diego - ...` / `Capt_Diego -That ...`
    if let Some((name, body)) = t.split_once(" -")
        && name.contains('_')
        && !name.contains(' ')
        && name.len() <= 24
    {
        return format!("{} - {}", short_name(name), body.trim_start_matches('-').trim_start());
    }
    t.to_string()
}

/// `DisSol_Paul` -> `PAUL`, `FISHER` -> `FISHER`.
fn short_name(name: &str) -> String {
    name.rsplit('_').next().unwrap_or(name).to_uppercase()
}

/// Parses an Unreal `.int` file (UTF-16 with BOM, or 8-bit) into section -> key -> value.
pub fn parse_int(bytes: &[u8]) -> HashMap<String, HashMap<String, String>> {
    let text: String = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        bytes.iter().map(|&b| b as char).collect()
    };
    let mut out: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut sec: Option<String> = None;
    for line in text.lines() {
        let l = line.trim_end_matches('\r');
        let lt = l.trim();
        if lt.starts_with('[') && lt.ends_with(']') {
            let s = lt[1..lt.len() - 1].to_string();
            out.entry(s.clone()).or_default();
            sec = Some(s);
        } else if let Some(s) = &sec
            && let Some((k, v)) = l.split_once('=')
        {
            out.entry(s.clone()).or_default().entry(k.trim().to_string()).or_insert_with(|| v.to_string());
        }
    }
    out
}

/// Pairs `subtitle_map.rs` with the texts found by `read_file(stem)` (the `.int` bytes).
pub fn collect_lines(mut read_file: impl FnMut(&str) -> Option<Vec<u8>>) -> Vec<(String, String)> {
    let mut files: HashMap<&str, Option<HashMap<String, HashMap<String, String>>>> = HashMap::new();
    let mut out = Vec::new();
    for &(sound, stem, section, key) in crate::subtitle_map::SUBTITLE_MAP {
        let parsed = files.entry(stem).or_insert_with(|| read_file(stem).map(|b| parse_int(&b)));
        let Some(text) = parsed.as_ref().and_then(|p| p.get(section)).and_then(|s| s.get(key)) else {
            continue;
        };
        let t = text.trim();
        if t.is_empty() || t == "(null)" {
            continue;
        }
        out.push((sound.to_string(), tidy_text(t)));
    }
    out
}

/// Reads the player's English text files: loose `Data/System/Localization/<stem>.int` first,
/// then the copy inside `System/dynamic-pc.umd`.
pub fn collect_lines_from_game(game_root: &Path) -> Vec<(String, String)> {
    use crate::patcher::find_child_ci;
    let loc_dir = find_child_ci(&find_child_ci(&find_child_ci(game_root, "Data"), "System"), "Localization");
    let umd_path = crate::patcher::find_child_ci(&crate::patcher::find_child_ci(game_root, "System"), "dynamic-pc.umd");
    let umd_open = crate::umd::UmdReader::open(&umd_path);
    let mut status = format!(
        "SCCT co-op enhancer - subtitle texts (written when subtitles are prepared)\r\nArchive: {} ({})\r\nLoose folder: {}\r\n",
        umd_path.display(),
        match &umd_open {
            Ok(_) => "opened".to_string(),
            Err(e) => format!("NOT opened: {:#}", e),
        },
        loc_dir.display()
    );
    let mut umd = umd_open.ok();
    let mut per_file: Vec<String> = Vec::new();
    let lines = collect_lines(|stem| {
        let loose = crate::patcher::find_child_ci(&loc_dir, &format!("{}.int", stem));
        if let Ok(b) = std::fs::read(&loose) {
            per_file.push(format!("{}.int: loose file, {} bytes", stem, b.len()));
            return Some(b);
        }
        let r = umd.as_mut().and_then(|u| u.read(&format!("data\\system\\localization\\{}.int", stem.to_lowercase())));
        per_file.push(match &r {
            Some(b) => format!("{}.int: from archive, {} bytes", stem, b.len()),
            None => format!("{}.int: NOT FOUND", stem),
        });
        r
    });
    status.push_str(&format!("Lines with text: {} of {} in the table\r\n", lines.len(), crate::subtitle_map::SUBTITLE_MAP.len()));
    for l in per_file {
        status.push_str(&l);
        status.push_str("\r\n");
    }
    for (snd, text) in lines.iter().filter(|(s, _)| s.contains("_04_030_") || s.contains("_05_110_")).take(6) {
        status.push_str(&format!("  sample {} = {}\r\n", snd, text));
    }
    let _ = std::fs::write(crate::patcher::find_child_ci(game_root, "System").join("scct_subtitles_status.txt"), status);
    lines
}

/// Builds the page; returns (bytes, stub VA).
pub fn build_page(base: u32, lines: &[(String, String)]) -> (Vec<u8>, u32) {
    let n = lines.len().max(1);
    let slots = (n * 2).next_power_of_two();
    let mask = (slots - 1) as u32;
    let strings_off = TABLE_OFF as usize + slots * 12;
    let mut page = vec![0u8; strings_off];
    let mut strings: Vec<u8> = Vec::new();
    for (name, text) in lines {
        let name_va = base + (strings_off + strings.len()) as u32;
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        while strings.len() % 2 != 0 {
            strings.push(0);
        }
        let text_va = base + (strings_off + strings.len()) as u32;
        for u in text.encode_utf16() {
            strings.extend_from_slice(&u.to_le_bytes());
        }
        strings.extend_from_slice(&[0, 0]);
        let h = fnv1a(name.as_bytes());
        let mut i = (h & mask) as usize;
        loop {
            let at = TABLE_OFF as usize + i * 12;
            if page[at + 4..at + 8] == [0, 0, 0, 0] {
                page[at..at + 4].copy_from_slice(&h.to_le_bytes());
                page[at + 4..at + 8].copy_from_slice(&name_va.to_le_bytes());
                page[at + 8..at + 12].copy_from_slice(&text_va.to_le_bytes());
                break;
            }
            i = (i + 1) & mask as usize;
        }
    }
    page.extend_from_slice(&strings);

    let table = base + TABLE_OFF;
    let mut a = AsmBuilder::with_limit(base + CODE_OFF, CODE_LIMIT);
    let stub = a.cur_va();
    // esp = Talk's frame: [esp+0x14] = the Sound argument. eax/ecx/edx are free here.
    a.emit(&[0x8B, 0x44, 0x24, 0x14]); // mov eax, [esp+0x14]
    a.emit(&[0x85, 0xC0]); // test eax, eax
    a.jcc_rel32(0x84, "none"); // jz none
    a.emit(&[0x56, 0x57, 0x53]); // push esi; push edi; push ebx
    a.emit(&[0x8B, 0x40, 0x20]); // mov eax, [eax+0x20] (FName index)
    a.emit(&[0x3B, 0x05]);
    a.u32(GNAMES_COUNT_VA); // cmp eax, [GNames.Num]
    a.jcc_rel32(0x83, "miss"); // jae miss
    a.emit(&[0x8B, 0x0D]);
    a.u32(GNAMES_VA); // mov ecx, [GNames.Data]
    a.emit(&[0x8B, 0x34, 0x81]); // mov esi, [ecx+eax*4]
    a.emit(&[0x85, 0xF6]); // test esi, esi
    a.jcc_rel32(0x84, "miss");
    a.emit(&[0x83, 0xC6, 0x0C]); // add esi, 0x0C (ANSI name)
    a.emit(&[0xBA]);
    a.u32(0x811C_9DC5); // mov edx, FNV offset basis
    a.emit(&[0x89, 0xF7]); // mov edi, esi
    a.label("hash");
    a.emit(&[0x0F, 0xB6, 0x0F]); // movzx ecx, byte [edi]
    a.emit(&[0x85, 0xC9]); // test ecx, ecx
    a.jcc_rel8(0x74, "hashed");
    a.emit(&[0x31, 0xCA]); // xor edx, ecx
    a.emit(&[0x69, 0xD2]);
    a.u32(0x0100_0193); // imul edx, edx, FNV prime
    a.emit(&[0x47]); // inc edi
    a.jcc_rel8(0xEB, "hash");
    a.label("hashed");
    a.emit(&[0x89, 0xD3]); // mov ebx, edx (full hash)
    a.emit(&[0x81, 0xE2]);
    a.u32(mask); // and edx, mask
    a.label("probe");
    a.emit(&[0x6B, 0xFA, 0x0C]); // imul edi, edx, 12
    a.emit(&[0x81, 0xC7]);
    a.u32(table); // add edi, table
    a.emit(&[0x8B, 0x4F, 0x04]); // mov ecx, [edi+4] (name)
    a.emit(&[0x85, 0xC9]); // test ecx, ecx
    a.jcc_rel32(0x84, "miss"); // empty slot: not in the table
    a.emit(&[0x39, 0x1F]); // cmp [edi], ebx
    a.jcc_rel8(0x75, "next");
    a.emit(&[0x56]); // push esi
    a.label("cmp");
    a.emit(&[0x8A, 0x06]); // mov al, [esi]
    a.emit(&[0x3A, 0x01]); // cmp al, [ecx]
    a.jcc_rel8(0x75, "differ");
    a.emit(&[0x84, 0xC0]); // test al, al
    a.jcc_rel8(0x74, "found");
    a.emit(&[0x46, 0x41]); // inc esi; inc ecx
    a.jcc_rel8(0xEB, "cmp");
    a.label("differ");
    a.emit(&[0x5E]); // pop esi
    a.label("next");
    a.emit(&[0x42]); // inc edx
    a.emit(&[0x81, 0xE2]);
    a.u32(mask); // and edx, mask
    a.jcc_rel8(0xEB, "probe");
    a.label("found");
    a.emit(&[0x5E]); // pop esi
    a.emit(&[0x8B, 0x47, 0x08]); // mov eax, [edi+8] (text)
    a.emit(&[0xF0, 0xFF, 0x05]);
    a.u32(base); // lock inc [lines shown]
    a.emit(&[0x5B, 0x5F, 0x5E]); // pop ebx; pop edi; pop esi
    a.emit(&[0x50]); // push eax (text instead of L"")
    a.jmp_external(RESUME_VA);
    a.label("miss");
    a.emit(&[0x5B, 0x5F, 0x5E]); // pop ebx; pop edi; pop esi
    a.label("none");
    a.emit(HOOK_ORIG); // push L""
    a.jmp_external(RESUME_VA);
    let code = a.finish();
    page[CODE_OFF as usize..CODE_OFF as usize + code.len()].copy_from_slice(&code);
    (page, stub)
}

/// Installs the stub when texts were prepared. Returns the page address, or 0.
#[cfg(windows)]
pub unsafe fn install(
    h_process: windows_sys::Win32::Foundation::HANDLE,
    write_fn: unsafe fn(windows_sys::Win32::Foundation::HANDLE, usize, &[u8], bool),
) -> usize {
    let lines = PREPARED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if lines.is_empty() {
        return 0;
    }
    let (probe, _) = build_page(0x1000_0000, &lines);
    let size = probe.len().div_ceil(0x1000) * 0x1000;
    let base = unsafe {
        crate::trace::install_page_trampoline(
            h_process,
            write_fn,
            "SUBTITLES",
            HOOK_VA,
            HOOK_ORIG,
            size,
            |base_va| build_page(base_va, &lines),
        )
    };
    if base != 0 {
        crate::scct_log!("  [SUBTITLES] Voice-line subtitles on ({} lines)", lines.len());
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tidy_and_parse() {
        assert_eq!(tidy_text("-DisSol_Paul- Hey...you're not supposed to be here!"), "PAUL - Hey...you're not supposed to be here!");
        assert_eq!(tidy_text("Capt_Diego -That son of a--he"), "DIEGO - That son of a--he");
        assert_eq!(tidy_text("FISHER - Gotcha..."), "FISHER - Gotcha...");
        assert_eq!(tidy_text("Wh..what... oh... three."), "Wh..what... oh... three.");
        let mut f = vec![0xFF, 0xFE];
        for u in "[P_X_Interro]\r\nSpeech_0001L=-FISHER- Gotcha...\r\nSpeech_0002L=(null)\r\n".encode_utf16() {
            f.extend_from_slice(&u.to_le_bytes());
        }
        let p = parse_int(&f);
        assert_eq!(p["P_X_Interro"]["Speech_0001L"], "-FISHER- Gotcha...");
    }

    #[test]
    fn hook_pushes_the_empty_text() {
        assert_eq!(&HOOK_ORIG[1..], &EMPTY_WSTR_VA.to_le_bytes());
        assert_eq!(RESUME_VA, HOOK_VA + HOOK_ORIG.len() as u32);
    }

    #[test]
    fn map_is_unique_and_page_builds() {
        let mut seen = std::collections::HashSet::new();
        for &(s, _, _, k) in crate::subtitle_map::SUBTITLE_MAP {
            assert!(seen.insert(s), "duplicate {}", s);
            assert!(k.starts_with("Speech_"));
        }
        assert!(crate::subtitle_map::SUBTITLE_MAP.len() > 2000);
        let lines = vec![("Play_A".to_string(), "FISHER - Hi".to_string()), ("Play_B".to_string(), "Bye".to_string())];
        let (page, stub) = build_page(0x0700_0000, &lines);
        assert_eq!(stub, 0x0700_0000 + CODE_OFF);
        assert!(page.len() > TABLE_OFF as usize);
    }
}
