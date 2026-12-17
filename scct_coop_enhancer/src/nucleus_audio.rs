//! Nucleus split-screen audio routing: sound from only one Nucleus window.
//!
//! Uses the Windows per-app volume (the Volume Mixer's mute) for each game process. The game
//! itself is not changed: its sounds still play, so co-op scripts that wait on a sound behave
//! the same on both PCs. Applied by the Nucleus watcher every couple of seconds, because a
//! game only gets an audio session after it starts its sound engine.

#![cfg_attr(not(windows), allow(dead_code))]

/// Which Nucleus window keeps its sound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NucleusSound {
    /// Both windows play sound (no change).
    Both,
    /// Only Instance #1 plays sound.
    Instance1,
    /// Only Instance #2 plays sound.
    Instance2,
}

impl NucleusSound {
    pub fn label(self) -> &'static str {
        match self {
            Self::Both => "Both windows (original)",
            Self::Instance1 => "Instance #1 only",
            Self::Instance2 => "Instance #2 only",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Self::Both => "Both",
            Self::Instance1 => "Instance1",
            Self::Instance2 => "Instance2",
        }
    }
    pub fn from_key(k: &str) -> Self {
        match k.trim() {
            "Instance1" => Self::Instance1,
            "Instance2" => Self::Instance2,
            _ => Self::Both,
        }
    }
    /// Should the window in `slot` (0 = Instance #1) be muted?
    pub fn mute_slot(self, slot: usize) -> bool {
        match self {
            Self::Both => false,
            Self::Instance1 => slot != 0,
            Self::Instance2 => slot != 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NucleusAudioPrefs {
    pub sound: NucleusSound,
    /// A window was muted by us before: unmute once when turned off again.
    pub mute_used: bool,
}

impl Default for NucleusAudioPrefs {
    fn default() -> Self {
        Self {
            sound: NucleusSound::Both,
            mute_used: false,
        }
    }
}

fn prefs_path(game_root: &Path) -> PathBuf {
    crate::patcher::find_child_ci(game_root, "System").join("scct_enhancer_options.ini")
}

pub fn load_prefs(game_root: &Path) -> NucleusAudioPrefs {
    let mut o = NucleusAudioPrefs::default();
    let Ok(text) = std::fs::read_to_string(prefs_path(game_root)) else {
        return o;
    };
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "NucleusSound" => o.sound = NucleusSound::from_key(v),
                "MuteUsed" => o.mute_used = v.trim() == "1",
                _ => {}
            }
        }
    }
    o
}

pub fn save_prefs(game_root: &Path, o: &NucleusAudioPrefs) -> std::io::Result<()> {
    let text = format!(
        "; Written by scct_coop_enhancer (Nucleus audio prefs, launcher only)\r\n[Nucleus]\r\nNucleusSound={}\r\nMuteUsed={}\r\n",
        o.sound.key(),
        o.mute_used as u8,
    );
    std::fs::write(prefs_path(game_root), text)
}

use std::path::{Path, PathBuf};

/// Sets the Windows mute of every audio session that belongs to `pid` (all output devices).
/// Returns how many sessions were found (0: the game has no sound session yet).
#[cfg(windows)]
pub fn set_process_mute(pid: u32, mute: bool) -> usize {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    };
    use windows_sys::core::GUID;

    const CLSID_MM_DEVICE_ENUMERATOR: GUID = GUID::from_u128(0xBCDE0395_E52F_467C_8E3D_C4579291692E);
    const IID_IMM_DEVICE_ENUMERATOR: GUID = GUID::from_u128(0xA95664D2_9614_4F35_A746_DE8DB63617E6);
    const IID_IAUDIO_SESSION_MANAGER2: GUID = GUID::from_u128(0x77AA99A0_1BD6_484F_8BC7_2C654C9A9B6F);
    const IID_IAUDIO_SESSION_CONTROL2: GUID = GUID::from_u128(0xBFB7FF88_7239_4FC9_8FA2_07C950BE9C6D);
    const IID_ISIMPLE_AUDIO_VOLUME: GUID = GUID::from_u128(0x87CE5498_68D6_44E5_9215_6DA47EF883D8);
    const E_RENDER: i32 = 0;
    const DEVICE_STATE_ACTIVE: u32 = 1;

    type Obj = *mut c_void;
    unsafe fn vt(obj: Obj, slot: usize) -> *const c_void {
        unsafe { *(*(obj as *const *const *const c_void)).add(slot) }
    }
    unsafe fn release(obj: Obj) {
        if !obj.is_null() {
            unsafe {
                let f: extern "system" fn(Obj) -> u32 = std::mem::transmute(vt(obj, 2));
                f(obj);
            }
        }
    }
    unsafe fn qi(obj: Obj, iid: &GUID) -> Obj {
        unsafe {
            let f: extern "system" fn(Obj, *const GUID, *mut Obj) -> i32 = std::mem::transmute(vt(obj, 0));
            let mut out: Obj = std::ptr::null_mut();
            if f(obj, iid, &mut out) < 0 { std::ptr::null_mut() } else { out }
        }
    }

    let mut found = 0usize;
    unsafe {
        CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32);
        let mut enumr: Obj = std::ptr::null_mut();
        if CoCreateInstance(&CLSID_MM_DEVICE_ENUMERATOR, std::ptr::null_mut(), CLSCTX_ALL, &IID_IMM_DEVICE_ENUMERATOR, &mut enumr) < 0
            || enumr.is_null()
        {
            return 0;
        }
        // IMMDeviceEnumerator::EnumAudioEndpoints (3)
        let enum_endpoints: extern "system" fn(Obj, i32, u32, *mut Obj) -> i32 = std::mem::transmute(vt(enumr, 3));
        let mut coll: Obj = std::ptr::null_mut();
        if enum_endpoints(enumr, E_RENDER, DEVICE_STATE_ACTIVE, &mut coll) >= 0 && !coll.is_null() {
            // IMMDeviceCollection::GetCount (3), Item (4)
            let get_count: extern "system" fn(Obj, *mut u32) -> i32 = std::mem::transmute(vt(coll, 3));
            let item: extern "system" fn(Obj, u32, *mut Obj) -> i32 = std::mem::transmute(vt(coll, 4));
            let mut ndev = 0u32;
            get_count(coll, &mut ndev);
            for d in 0..ndev {
                let mut dev: Obj = std::ptr::null_mut();
                if item(coll, d, &mut dev) < 0 || dev.is_null() {
                    continue;
                }
                // IMMDevice::Activate (3)
                let activate: extern "system" fn(Obj, *const GUID, u32, *const c_void, *mut Obj) -> i32 =
                    std::mem::transmute(vt(dev, 3));
                let mut mgr: Obj = std::ptr::null_mut();
                if activate(dev, &IID_IAUDIO_SESSION_MANAGER2, CLSCTX_ALL, std::ptr::null(), &mut mgr) >= 0 && !mgr.is_null() {
                    // IAudioSessionManager2::GetSessionEnumerator (5)
                    let get_enum: extern "system" fn(Obj, *mut Obj) -> i32 = std::mem::transmute(vt(mgr, 5));
                    let mut senum: Obj = std::ptr::null_mut();
                    if get_enum(mgr, &mut senum) >= 0 && !senum.is_null() {
                        // IAudioSessionEnumerator::GetCount (3), GetSession (4)
                        let s_count: extern "system" fn(Obj, *mut i32) -> i32 = std::mem::transmute(vt(senum, 3));
                        let s_get: extern "system" fn(Obj, i32, *mut Obj) -> i32 = std::mem::transmute(vt(senum, 4));
                        let mut ns = 0i32;
                        s_count(senum, &mut ns);
                        for i in 0..ns {
                            let mut ctl: Obj = std::ptr::null_mut();
                            if s_get(senum, i, &mut ctl) < 0 || ctl.is_null() {
                                continue;
                            }
                            let ctl2 = qi(ctl, &IID_IAUDIO_SESSION_CONTROL2);
                            if !ctl2.is_null() {
                                // IAudioSessionControl2::GetProcessId (14)
                                let get_pid: extern "system" fn(Obj, *mut u32) -> i32 = std::mem::transmute(vt(ctl2, 14));
                                let mut spid = 0u32;
                                if get_pid(ctl2, &mut spid) >= 0 && spid == pid {
                                    let vol = qi(ctl, &IID_ISIMPLE_AUDIO_VOLUME);
                                    if !vol.is_null() {
                                        // ISimpleAudioVolume::SetMute (5)
                                        let set_mute: extern "system" fn(Obj, i32, *const GUID) -> i32 =
                                            std::mem::transmute(vt(vol, 5));
                                        set_mute(vol, mute as i32, std::ptr::null());
                                        found += 1;
                                        release(vol);
                                    }
                                }
                                release(ctl2);
                            }
                            release(ctl);
                        }
                        release(senum);
                    }
                    release(mgr);
                }
                release(dev);
            }
            release(coll);
        }
        release(enumr);
    }
    found
}

#[cfg(not(windows))]
pub fn set_process_mute(_pid: u32, _mute: bool) -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slots() {
        assert!(!NucleusSound::Both.mute_slot(1));
        assert!(!NucleusSound::Instance1.mute_slot(0));
        assert!(NucleusSound::Instance1.mute_slot(1));
        assert!(NucleusSound::Instance2.mute_slot(0));
        assert!(!NucleusSound::Instance2.mute_slot(1));
        assert_eq!(NucleusSound::from_key("Instance2"), NucleusSound::Instance2);
        assert_eq!(NucleusSound::from_key("junk"), NucleusSound::Both);
    }

    #[test]
    fn prefs_round_trip() {
        let dir = std::env::temp_dir().join("scct_nucleus_prefs_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("System")).unwrap();
        assert_eq!(load_prefs(&dir), NucleusAudioPrefs::default());
        let p = NucleusAudioPrefs {
            sound: NucleusSound::Instance2,
            mute_used: true,
        };
        save_prefs(&dir, &p).unwrap();
        assert_eq!(load_prefs(&dir), p);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
