//! Zero-crate Windows DPAPI (`crypt32.dll`) per-user encryption for sensitive local data
//! (e.g., opt-in clipboard history stored on disk under `<data_dir>\clipboard-history.dpapi`).
//!
//! Uses `CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN` and user-SID
//! binding (`flags = 0x1`, NOT `LOCAL_MACHINE`), so ciphertext can only be decrypted by the same
//! Windows user account on the same machine. Zero external crates.

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
const MAGIC: &[u8; 8] = b"RWDP01\0\0";

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        pDataIn: *const DataBlob,
        szDataDescr: *const u16,
        pOptionalEntropy: *const DataBlob,
        pvReserved: *mut c_void,
        pPromptStruct: *const c_void,
        dwFlags: u32,
        pDataOut: *mut DataBlob,
    ) -> i32;

    fn CryptUnprotectData(
        pDataIn: *const DataBlob,
        ppszDataDescr: *mut *mut u16,
        pOptionalEntropy: *const DataBlob,
        pvReserved: *mut c_void,
        pPromptStruct: *const c_void,
        dwFlags: u32,
        pDataOut: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(hMem: *mut c_void) -> *mut c_void;
}

/// Volatile-zeroes a raw memory buffer before releasing it to the OS heap so decrypted
/// clipboard plaintext does not linger in freed `LocalAlloc` pages.
unsafe fn volatile_zero_bytes(ptr: *mut u8, len: usize) {
    for i in 0..len {
        unsafe {
            std::ptr::write_volatile(ptr.add(i), 0u8);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Encrypts `plain` using Windows DPAPI bound to the current user SID (zero UI prompts).
pub fn protect_user_bytes(plain: &[u8]) -> Result<Vec<u8>, String> {
    if plain.len() > (u32::MAX as usize / 2) {
        return Err("plaintext exceeds DPAPI size cap".into());
    }
    let in_blob = DataBlob {
        cb_data: plain.len() as u32,
        pb_data: if plain.is_empty() {
            null_mut()
        } else {
            plain.as_ptr().cast_mut()
        },
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: null_mut(),
    };
    // SAFETY: `in_blob` points to valid `plain` bytes for the duration of the call; `out_blob`
    // buffer allocated by CryptProtectData is unconditionally freed via `LocalFree`.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err("CryptProtectData failed".into());
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
        let v = slice.to_vec();
        let _ = LocalFree(out_blob.pb_data.cast());
        v
    };
    Ok(out)
}

/// Decrypts a DPAPI blob created by `protect_user_bytes` for the current user SID.
pub fn unprotect_user_bytes(cipher: &[u8]) -> Result<Vec<u8>, String> {
    if cipher.is_empty() || cipher.len() > (u32::MAX as usize / 2) {
        return Err("invalid DPAPI ciphertext length".into());
    }
    let in_blob = DataBlob {
        cb_data: cipher.len() as u32,
        pb_data: cipher.as_ptr().cast_mut(),
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: null_mut(),
    };
    // SAFETY: `in_blob` points to valid `cipher` bytes; `out_blob` is wiped and unconditionally freed via `LocalFree`.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err("CryptUnprotectData failed".into());
    }
    let out = unsafe {
        let len = out_blob.cb_data as usize;
        let v = if len == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(out_blob.pb_data, len).to_vec()
        };
        volatile_zero_bytes(out_blob.pb_data, len);
        let _ = LocalFree(out_blob.pb_data.cast());
        v
    };
    Ok(out)
}

pub fn clip_dpapi_path(dir: &Path) -> PathBuf {
    dir.join("clipboard-history.dpapi")
}

pub fn clip_legacy_tsv_path(dir: &Path) -> PathBuf {
    dir.join("clipboard-history.tsv")
}

pub fn clip_pins_dpapi_path(dir: &Path) -> PathBuf {
    dir.join("clipboard-pins.dpapi")
}

pub fn clip_pins_legacy_tsv_path(dir: &Path) -> PathBuf {
    dir.join("clipboard-pins.tsv")
}

fn read_dpapi_or_legacy(enc_path: &Path, legacy_path: &Path) -> Option<String> {
    if enc_path.exists() {
        let raw = fs::read(enc_path).ok()?;
        if raw.len() <= MAGIC.len() || &raw[..MAGIC.len()] != MAGIC {
            return None;
        }
        let plain = unprotect_user_bytes(&raw[MAGIC.len()..]).ok()?;
        return String::from_utf8(plain).ok();
    }
    fs::read_to_string(legacy_path).ok()
}

fn write_dpapi_atomic_and_remove_legacy(
    dir: &Path,
    enc_path: &Path,
    legacy_path: &Path,
    text: &str,
) -> Result<(), String> {
    // Security: DPAPI clipboard files are strictly Medium-IL user-scope; fail closed unless
    // caller is confirmed unprivileged and has zero NTFS reparse points / junctions in the chain.
    if !crate::nt_basis::is_confirmed_unprivileged() {
        return Err("refusing DPAPI clipboard write from elevated/unverified process".into());
    }
    if !crate::paths::has_no_reparse_in_chain(enc_path) {
        return Err("refusing DPAPI clipboard write through reparse point / junction".into());
    }
    let _ = fs::create_dir_all(dir);
    let cipher = protect_user_bytes(text.as_bytes())?;
    let mut payload = Vec::with_capacity(MAGIC.len() + cipher.len());
    payload.extend_from_slice(MAGIC);
    payload.extend_from_slice(&cipher);

    let tmp = enc_path.with_extension(format!("dpapi.{}.tmp", std::process::id()));
    {
        let mut f = File::create(&tmp).map_err(|e| format!("create dpapi tmp: {e}"))?;
        f.write_all(&payload)
            .map_err(|e| format!("write dpapi tmp: {e}"))?;
        f.sync_all().map_err(|e| format!("sync dpapi tmp: {e}"))?;
    }
    if let Err(e) = fs::rename(&tmp, enc_path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename dpapi file: {e}"));
    }
    if legacy_path.exists() {
        let _ = fs::remove_file(legacy_path);
    }
    Ok(())
}

/// Reads clipboard history TSV from DPAPI-encrypted `clipboard-history.dpapi` (falling back
/// read-only to legacy `clipboard-history.tsv` ONLY when `.dpapi` does not yet exist).
pub fn read_clip_history_raw(dir: &Path) -> Option<String> {
    read_dpapi_or_legacy(&clip_dpapi_path(dir), &clip_legacy_tsv_path(dir))
}

/// Encrypts, flushes (`sync_all`), and atomically persists clipboard history via DPAPI, then removes legacy `.tsv`.
pub fn write_clip_history_atomic(dir: &Path, tsv: &str) -> Result<(), String> {
    write_dpapi_atomic_and_remove_legacy(
        dir,
        &clip_dpapi_path(dir),
        &clip_legacy_tsv_path(dir),
        tsv,
    )
}

/// Reads pinned clipboard items from DPAPI-encrypted `clipboard-pins.dpapi`.
pub fn read_clip_pins_raw(dir: &Path) -> Option<String> {
    read_dpapi_or_legacy(&clip_pins_dpapi_path(dir), &clip_pins_legacy_tsv_path(dir))
}

/// Encrypts, flushes, and atomically persists pinned clipboard items via DPAPI, removing legacy `clipboard-pins.tsv`.
pub fn write_clip_pins_atomic(dir: &Path, tsv: &str) -> Result<(), String> {
    write_dpapi_atomic_and_remove_legacy(
        dir,
        &clip_pins_dpapi_path(dir),
        &clip_pins_legacy_tsv_path(dir),
        tsv,
    )
}

/// Unconditionally migrates any legacy plaintext `clipboard-history.tsv` / `clipboard-pins.tsv`
/// to user-bound DPAPI files and removes the plaintext `.tsv` files (called on `rustwind` startup
/// even when `clipboard_history = false`, so upgrades never leave plaintext on disk).
pub fn migrate_legacy_plaintext_clipboard_files(dir: &Path) {
    if !crate::nt_basis::is_confirmed_unprivileged() {
        return;
    }
    for (enc, legacy) in [
        (clip_dpapi_path(dir), clip_legacy_tsv_path(dir)),
        (clip_pins_dpapi_path(dir), clip_pins_legacy_tsv_path(dir)),
    ] {
        if legacy.is_file() {
            if enc.is_file() {
                let _ = fs::remove_file(&legacy);
            } else if let Ok(raw) = fs::read_to_string(&legacy) {
                let _ = write_dpapi_atomic_and_remove_legacy(dir, &enc, &legacy, &raw);
            }
        }
    }
}

/// Deletes both encrypted and legacy plaintext clipboard history files cleanly.
pub fn clear_clip_history(dir: &Path) -> Result<(), String> {
    if !crate::nt_basis::is_confirmed_unprivileged() {
        return Err("refusing DPAPI clipboard delete from elevated/unverified process".into());
    }
    for p in [clip_dpapi_path(dir), clip_legacy_tsv_path(dir)] {
        if !crate::paths::has_no_reparse_in_chain(&p) {
            return Err("refusing clipboard delete through reparse point / junction".into());
        }
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("remove {}: {e}", p.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrips_unicode_and_rejects_tampered_ciphertext() {
        let msg = "1700000000\tnotepad.exe\tПривет RustWin DPAPI 🔒";
        let mut ct = protect_user_bytes(msg.as_bytes()).expect("CryptProtectData must succeed");
        assert_ne!(ct.as_slice(), msg.as_bytes());
        let pt = unprotect_user_bytes(&ct).expect("CryptUnprotectData must succeed");
        assert_eq!(String::from_utf8(pt).unwrap(), msg);

        // Tamper a byte in the ciphertext and verify integrity failure
        let mid = ct.len() / 2;
        ct[mid] ^= 0xFF;
        assert!(unprotect_user_bytes(&ct).is_err());
    }
}
