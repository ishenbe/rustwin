// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]
//! Native Zero-CMake Windows Executable Builder (`builder.rs`).
//!
//! Eliminates the need for CMake or manual `vcvars64.bat` environment activation for
//! single-file and multi-file C, C++, and Rust projects on Windows 10 22H2+ / Windows 11.
//!
//! Strict architectural invariants:
//! - Zero external crates (`std` only) and zero `OpenProcess` FFI declarations.
//! - Direct child process invocation via `std::process::Command` (never `cmd.exe /C`).
//! - Automatic MSVC (`cl.exe` + `link.exe`) & Windows Kits 10 SDK (`ucrt`, `um`, `shared`)
//!   environment synthesis (`INCLUDE`, `LIB`, `PATH`) with fallback to `clang++`/`clang` and `g++`/`gcc`.
//! - Fail-closed manifest & path validation rejecting path traversal (`..`), UNC/NT-device paths,
//!   NTFS reparse points/junctions (`has_no_reparse_in_chain`), and shell metacharacters.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::json_escape;
use crate::paths::{has_no_reparse_in_chain, system_drive_letter, user_profile_dir};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static OBJ_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Toolchain Discovery
// ---------------------------------------------------------------------------

/// Discovered Visual Studio MSVC toolchain plus exact MSVC & Windows Kits 10 SDK paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsvcToolchain {
    pub vs_install_dir: PathBuf,
    pub version: String,
    pub cl_exe: PathBuf,
    pub link_exe: PathBuf,
    pub include_dirs: Vec<PathBuf>,
    pub lib_dirs: Vec<PathBuf>,
    pub windows_sdk_version: Option<String>,
}

impl MsvcToolchain {
    /// Returns `true` when both MSVC headers/libs and a Windows 10/11 SDK (`ucrt`, `um`, `shared`)
    /// were resolved cleanly.
    pub fn has_complete_sdk(&self) -> bool {
        self.windows_sdk_version.is_some()
            && !self.include_dirs.is_empty()
            && !self.lib_dirs.is_empty()
    }
}

/// Complete snapshot of native C/C++/Rust build toolchains installed on the local Windows machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainReport {
    pub msvc: Option<MsvcToolchain>,
    pub clang_pp: Option<PathBuf>,
    pub clang: Option<PathBuf>,
    pub gpp: Option<PathBuf>,
    pub gcc: Option<PathBuf>,
    pub rustc: Option<PathBuf>,
    pub cargo: Option<PathBuf>,
    pub ninja: Option<PathBuf>,
    pub cmake: Option<PathBuf>,
}

impl ToolchainReport {
    /// Returns `true` if at least one usable C/C++ compiler is installed.
    pub fn has_c_cpp_compiler(&self) -> bool {
        self.msvc.as_ref().is_some_and(MsvcToolchain::has_complete_sdk)
            || self.clang_pp.is_some()
            || self.clang.is_some()
            || self.gpp.is_some()
            || self.gcc.is_some()
    }

    /// Returns `true` if `rustc.exe` is available.
    pub fn has_rust(&self) -> bool {
        self.rustc.is_some()
    }

    /// Returns the preferred native C/C++ compiler name for zero-CMake builds, if any.
    pub fn preferred_cpp_compiler_name(&self) -> Option<&'static str> {
        if self.msvc.as_ref().is_some_and(MsvcToolchain::has_complete_sdk) {
            Some("MSVC cl.exe")
        } else if self.clang_pp.is_some() {
            Some("clang++")
        } else if self.gpp.is_some() {
            Some("g++")
        } else if self.clang.is_some() {
            Some("clang")
        } else if self.gcc.is_some() {
            Some("gcc")
        } else {
            None
        }
    }

    /// Concise one-line localized summary for `rustwin-hub` and `rustwin build --doctor`.
    pub fn summary_line(&self, russian: bool) -> String {
        let mut items: Vec<String> = Vec::new();
        if let Some(ref msvc) = self.msvc {
            if let Some(ref sdk) = msvc.windows_sdk_version {
                items.push(format!("MSVC {} (SDK {sdk})", msvc.version));
            } else if russian {
                items.push(format!("MSVC {} (без Windows SDK)", msvc.version));
            } else {
                items.push(format!("MSVC {} (no Windows SDK)", msvc.version));
            }
        }
        if self.clang_pp.is_some() {
            items.push("clang++".into());
        } else if self.clang.is_some() {
            items.push("clang".into());
        }
        if self.gpp.is_some() {
            items.push("g++".into());
        } else if self.gcc.is_some() {
            items.push("gcc".into());
        }
        if self.rustc.is_some() {
            items.push("rustc".into());
        }
        if self.cargo.is_some() {
            items.push("cargo".into());
        }
        if self.ninja.is_some() {
            items.push("ninja".into());
        }
        if self.cmake.is_some() {
            items.push("cmake".into());
        }

        if items.is_empty() {
            if russian {
                "Компиляторы C/C++/Rust не найдены — установите VS 2022 Build Tools (C++) или Rustup".into()
            } else {
                "No C/C++/Rust compilers detected — install VS 2022 Build Tools (C++) or Rustup".into()
            }
        } else if self.has_c_cpp_compiler() || self.has_rust() {
            if russian {
                format!("Готово к сборке без CMake: {}", items.join(", "))
            } else {
                format!("Ready for zero-CMake builds: {}", items.join(", "))
            }
        } else if russian {
            format!("Найдены только вспомогательные утилиты (нет готового компилятора): {}", items.join(", "))
        } else {
            format!("Only auxiliary tools found (no complete compiler ready): {}", items.join(", "))
        }
    }

    /// Serializes the toolchain probe snapshot to clean, escaped JSON (zero external crates).
    pub fn to_json(&self) -> String {
        let opt_path = |p: &Option<PathBuf>| match p {
            Some(pb) => format!("\"{}\"", json_escape(&pb.to_string_lossy())),
            None => "null".to_string(),
        };
        let path_array = |list: &[PathBuf]| {
            let inner: Vec<String> = list
                .iter()
                .map(|p| format!("\"{}\"", json_escape(&p.to_string_lossy())))
                .collect();
            format!("[{}]", inner.join(","))
        };
        let msvc_json = match &self.msvc {
            Some(m) => {
                let sdk = match &m.windows_sdk_version {
                    Some(v) => format!("\"{}\"", json_escape(v)),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"vs_install_dir\":\"{}\",\"version\":\"{}\",\"cl_exe\":\"{}\",\"link_exe\":\"{}\",\"windows_sdk_version\":{sdk},\"has_complete_sdk\":{},\"include_dirs\":{},\"lib_dirs\":{}}}",
                    json_escape(&m.vs_install_dir.to_string_lossy()),
                    json_escape(&m.version),
                    json_escape(&m.cl_exe.to_string_lossy()),
                    json_escape(&m.link_exe.to_string_lossy()),
                    m.has_complete_sdk(),
                    path_array(&m.include_dirs),
                    path_array(&m.lib_dirs),
                )
            }
            None => "null".to_string(),
        };

        let zero_cmake_ready = self.has_c_cpp_compiler() || self.has_rust();
        format!(
            "{{\"zero_cmake_ready\":{zero_cmake_ready},\"has_c_cpp_compiler\":{},\"has_rust\":{},\"msvc\":{msvc_json},\"clang_pp\":{},\"clang\":{},\"gpp\":{},\"gcc\":{},\"rustc\":{},\"cargo\":{},\"ninja\":{},\"cmake\":{},\"summary_en\":\"{}\",\"summary_ru\":\"{}\"}}",
            self.has_c_cpp_compiler(),
            self.has_rust(),
            opt_path(&self.clang_pp),
            opt_path(&self.clang),
            opt_path(&self.gpp),
            opt_path(&self.gcc),
            opt_path(&self.rustc),
            opt_path(&self.cargo),
            opt_path(&self.ninja),
            opt_path(&self.cmake),
            json_escape(&self.summary_line(false)),
            json_escape(&self.summary_line(true)),
        )
    }
}

fn is_local_drive_path(p: &Path) -> bool {
    if !p.is_absolute() {
        return false;
    }
    let Some(Component::Prefix(pref)) = p.components().next() else {
        return false;
    };
    !matches!(
        pref.kind(),
        Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_)
    )
}

fn is_safe_existing_dir(p: &Path) -> bool {
    is_local_drive_path(p) && p.is_dir() && has_no_reparse_in_chain(p)
}

fn is_safe_existing_file(p: &Path) -> bool {
    is_local_drive_path(p) && p.is_file() && has_no_reparse_in_chain(p)
}

fn program_files_dir() -> PathBuf {
    if let Some(pf) = crate::crash_guard::known_program_files()
        && is_local_drive_path(&pf)
    {
        return pf;
    }
    if let Ok(v) = std::env::var("ProgramFiles") {
        let p = PathBuf::from(v.trim());
        if is_local_drive_path(&p) {
            return p;
        }
    }
    PathBuf::from(format!("{}:\\Program Files", system_drive_letter()))
}

fn program_files_x86_dir() -> PathBuf {
    if let Ok(v) = std::env::var("ProgramFiles(x86)") {
        let p = PathBuf::from(v.trim());
        if is_local_drive_path(&p) {
            return p;
        }
    }
    PathBuf::from(format!("{}:\\Program Files (x86)", system_drive_letter()))
}

fn parse_version_tuple(name: &str) -> Option<Vec<u64>> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    if parts.is_empty() { None } else { Some(parts) }
}

fn query_vswhere_install_paths(vswhere: &Path) -> Vec<PathBuf> {
    if !is_safe_existing_file(vswhere) {
        return Vec::new();
    }
    let queries: &[&[&str]] = &[
        &[
            "-sort",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        &[
            "-sort",
            "-prerelease",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        &["-sort", "-prerelease", "-products", "*", "-property", "installationPath"],
    ];

    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for args in queries {
        let Ok(res) = Command::new(vswhere)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .args(*args)
            .output()
        else {
            continue;
        };
        if !res.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&res.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = PathBuf::from(trimmed);
            if is_safe_existing_dir(&p) {
                let key = p.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    out.push(p);
                }
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

fn collect_vs_install_candidates() -> Vec<PathBuf> {
    let pf = program_files_dir();
    let pf86 = program_files_x86_dir();

    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_unique = |p: PathBuf| {
        if !is_safe_existing_dir(&p) {
            return;
        }
        let key = p
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if seen.insert(key) {
            out.push(p);
        }
    };

    // 1. Primary discovery via `vswhere.exe`.
    for base in [&pf86, &pf] {
        let vswhere = base
            .join("Microsoft Visual Studio")
            .join("Installer")
            .join("vswhere.exe");
        for inst in query_vswhere_install_paths(&vswhere) {
            push_unique(inst);
        }
    }

    // 2. Fallback scan across VS 2026 / 18 / 2022 / 17 installations.
    let preferred_editions = [
        "BuildTools",
        "Community",
        "Professional",
        "Enterprise",
        "Preview",
        "Insiders",
    ];
    for base in [&pf, &pf86] {
        let vs_root = base.join("Microsoft Visual Studio");
        if !is_safe_existing_dir(&vs_root) {
            continue;
        }
        for year in ["2026", "18", "2022", "17"] {
            let year_dir = vs_root.join(year);
            if !is_safe_existing_dir(&year_dir) {
                continue;
            }
            for ed in preferred_editions {
                push_unique(year_dir.join(ed));
            }
            if let Ok(rd) = fs::read_dir(&year_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        push_unique(p);
                    }
                }
            }
        }
    }

    out
}

fn detect_windows_kits_sdk() -> Option<(String, Vec<PathBuf>, Vec<PathBuf>)> {
    let pf86 = program_files_x86_dir();
    let pf = program_files_dir();

    for base in [pf86, pf] {
        let kits = base.join("Windows Kits").join("10");
        let inc_root = kits.join("Include");
        let lib_root = kits.join("Lib");
        if !is_safe_existing_dir(&inc_root) || !is_safe_existing_dir(&lib_root) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&inc_root) else {
            continue;
        };
        let mut versions: Vec<(Vec<u64>, String)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let parsed = parse_version_tuple(&name)?;
                Some((parsed, name))
            })
            .collect();
        versions.sort_by(|a, b| b.0.cmp(&a.0));

        for (_, ver) in versions {
            let inc_ver = inc_root.join(&ver);
            let lib_ver = lib_root.join(&ver);
            let inc_ucrt = inc_ver.join("ucrt");
            let inc_um = inc_ver.join("um");
            let inc_shared = inc_ver.join("shared");
            let lib_ucrt = lib_ver.join("ucrt").join("x64");
            let lib_um = lib_ver.join("um").join("x64");

            if is_safe_existing_dir(&inc_ucrt)
                && is_safe_existing_dir(&inc_um)
                && is_safe_existing_dir(&inc_shared)
                && is_safe_existing_dir(&lib_ucrt)
                && is_safe_existing_dir(&lib_um)
            {
                let mut inc_dirs = vec![inc_ucrt, inc_um, inc_shared];
                for extra in ["winrt", "cppwinrt"] {
                    let p = inc_ver.join(extra);
                    if is_safe_existing_dir(&p) {
                        inc_dirs.push(p);
                    }
                }
                let lib_dirs = vec![lib_ucrt, lib_um];
                return Some((ver, inc_dirs, lib_dirs));
            }
        }
    }
    None
}

fn detect_msvc() -> Option<MsvcToolchain> {
    let vs_candidates = collect_vs_install_candidates();
    let sdk = detect_windows_kits_sdk();

    for vs_dir in vs_candidates {
        let msvc_root = vs_dir.join("VC").join("Tools").join("MSVC");
        if !is_safe_existing_dir(&msvc_root) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&msvc_root) else {
            continue;
        };
        let mut versions: Vec<(Vec<u64>, String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let parsed = parse_version_tuple(&name)?;
                Some((parsed, name, e.path()))
            })
            .collect();
        versions.sort_by(|a, b| b.0.cmp(&a.0));

        for (_, ver_str, ver_dir) in versions {
            let bin_dir = ver_dir.join("bin").join("Hostx64").join("x64");
            let cl_exe = bin_dir.join("cl.exe");
            let link_exe = bin_dir.join("link.exe");
            let msvc_inc = ver_dir.join("include");
            let msvc_lib = ver_dir.join("lib").join("x64");

            if is_safe_existing_file(&cl_exe)
                && is_safe_existing_file(&link_exe)
                && is_safe_existing_dir(&msvc_inc)
                && is_safe_existing_dir(&msvc_lib)
            {
                let mut include_dirs = vec![msvc_inc];
                let mut lib_dirs = vec![msvc_lib];
                let windows_sdk_version = if let Some((ref sdk_ver, ref sdk_inc, ref sdk_lib)) = sdk {
                    include_dirs.extend(sdk_inc.iter().cloned());
                    lib_dirs.extend(sdk_lib.iter().cloned());
                    Some(sdk_ver.clone())
                } else {
                    None
                };

                return Some(MsvcToolchain {
                    vs_install_dir: vs_dir,
                    version: ver_str,
                    cl_exe,
                    link_exe,
                    include_dirs,
                    lib_dirs,
                    windows_sdk_version,
                });
            }
        }
    }
    None
}

fn collect_path_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if !dir.as_os_str().is_empty() && is_local_drive_path(&dir) && dir.is_dir() {
                dirs.push(dir);
            }
        }
    }
    dirs
}

fn find_executable(exe_name: &str, path_dirs: &[PathBuf], extra_dirs: &[PathBuf]) -> Option<PathBuf> {
    let mut seen: HashSet<String> = HashSet::new();
    for dir in path_dirs.iter().chain(extra_dirs.iter()) {
        if !is_local_drive_path(dir) || !dir.is_dir() {
            continue;
        }
        let key = dir
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if !seen.insert(key) {
            continue;
        }
        let cand = dir.join(exe_name);
        if !cand.is_file() {
            continue;
        }
        // Reject UNC/network symlink escapes even when resolved via WinGet/Scoop link directories.
        if let Ok(canon) = fs::canonicalize(&cand) {
            let norm = PathBuf::from(canon.to_string_lossy().trim_start_matches(r"\\?\").to_string());
            if !is_local_drive_path(&norm) {
                continue;
            }
        }
        return Some(cand);
    }
    None
}

/// Probes all installed Windows native build toolchains: MSVC + Windows Kits 10 SDK,
/// Clang/LLVM, GCC/MinGW, Rust (`rustc`/`cargo`), Ninja, and CMake.
pub fn detect_toolchains() -> ToolchainReport {
    let msvc = detect_msvc();
    let path_dirs = collect_path_dirs();
    let pf = program_files_dir();
    let pf86 = program_files_x86_dir();

    let mut llvm_extras = vec![
        pf.join("LLVM").join("bin"),
        pf86.join("LLVM").join("bin"),
    ];
    if let Some(ref m) = msvc {
        llvm_extras.push(m.vs_install_dir.join("VC").join("Tools").join("Llvm").join("x64").join("bin"));
    }

    let mut cargo_extras = Vec::new();
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        let p = PathBuf::from(cargo_home.trim()).join("bin");
        if is_local_drive_path(&p) {
            cargo_extras.push(p);
        }
    }
    cargo_extras.push(user_profile_dir().join(".cargo").join("bin"));

    let mut ninja_extras = Vec::new();
    if let Some(ref m) = msvc {
        ninja_extras.push(
            m.vs_install_dir
                .join("Common7")
                .join("IDE")
                .join("CommonExtensions")
                .join("Microsoft")
                .join("CMake")
                .join("Ninja"),
        );
    }

    let cmake_extras = vec![
        pf.join("CMake").join("bin"),
        pf86.join("CMake").join("bin"),
    ];

    ToolchainReport {
        clang_pp: find_executable("clang++.exe", &path_dirs, &llvm_extras),
        clang: find_executable("clang.exe", &path_dirs, &llvm_extras),
        gpp: find_executable("g++.exe", &path_dirs, &[]),
        gcc: find_executable("gcc.exe", &path_dirs, &[]),
        rustc: find_executable("rustc.exe", &path_dirs, &cargo_extras),
        cargo: find_executable("cargo.exe", &path_dirs, &cargo_extras),
        ninja: find_executable("ninja.exe", &path_dirs, &ninja_extras),
        cmake: find_executable("cmake.exe", &path_dirs, &cmake_extras),
        msvc,
    }
}

// ---------------------------------------------------------------------------
// Declarative Zero-CMake Manifest (`rustbuild.toml`)
// ---------------------------------------------------------------------------

/// Declarative zero-CMake project manifest loaded from `rustbuild.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildManifest {
    pub name: String,
    pub sources: Vec<String>,
    pub include_dirs: Vec<String>,
    pub libs: Vec<String>,
    pub defines: Vec<String>,
    pub std: String,
    pub static_crt: bool,
}

const SHELL_METACHARS: &[char] = &[';', '|', '&', '`', '$', '>', '<'];

fn validate_no_shell_meta(s: &str, field: &str) -> Result<(), String> {
    if s.chars().any(|c| (c as u32) < 0x20 || SHELL_METACHARS.contains(&c)) {
        return Err(format!(
            "rejected shell metacharacter or control char in '{field}': '{s}'"
        ));
    }
    Ok(())
}

fn is_unc_or_nt_device_str(s: &str) -> bool {
    let t = s.trim();
    t.starts_with(r"\\")
        || t.starts_with("//")
        || t.starts_with(r"\??\")
        || t.starts_with("/??/")
        || t.starts_with(r"\\?\")
        || t.starts_with(r"\\.\")
}

fn has_parent_traversal_str(s: &str) -> bool {
    s.split(['/', '\\']).any(|seg| seg == "..")
}

fn validate_manifest_name(name: &str) -> Result<(), String> {
    let t = name.trim();
    if t.is_empty() {
        return Err("rustbuild.toml: 'name' must not be empty".into());
    }
    validate_no_shell_meta(t, "name")?;
    if is_unc_or_nt_device_str(t) || has_parent_traversal_str(t) || t.contains("..") {
        return Err(format!("rustbuild.toml: invalid path syntax in 'name': '{t}'"));
    }
    if t.starts_with('.') || t.starts_with('-') {
        return Err(format!(
            "rustbuild.toml: 'name' must not start with '.' or '-': '{t}'"
        ));
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "rustbuild.toml: 'name' must contain only ASCII [A-Za-z0-9_.-]: '{t}'"
        ));
    }
    Ok(())
}

fn validate_manifest_rel_path(val: &str, field: &str) -> Result<(), String> {
    let t = val.trim();
    if t.is_empty() {
        return Err(format!("rustbuild.toml: empty entry in '{field}'"));
    }
    validate_no_shell_meta(t, field)?;
    if is_unc_or_nt_device_str(t) {
        return Err(format!(
            "rustbuild.toml: UNC or NT-device path rejected in '{field}': '{t}'"
        ));
    }
    if has_parent_traversal_str(t) {
        return Err(format!(
            "rustbuild.toml: path traversal ('..') rejected in '{field}': '{t}'"
        ));
    }
    if t.starts_with('/') || t.starts_with('\\') || t.contains(':') {
        return Err(format!(
            "rustbuild.toml: '{field}' entries must be project-relative paths (got '{t}')"
        ));
    }
    if t.contains('"') || t.contains('\'') || t.contains('*') || t.contains('?') {
        return Err(format!(
            "rustbuild.toml: invalid path character in '{field}': '{t}'"
        ));
    }
    Ok(())
}

fn validate_manifest_lib(val: &str) -> Result<(), String> {
    let t = val.trim();
    if t.is_empty() {
        return Err("rustbuild.toml: empty entry in 'libs'".into());
    }
    validate_no_shell_meta(t, "libs")?;
    if is_unc_or_nt_device_str(t) || has_parent_traversal_str(t) || t.contains("..") {
        return Err(format!("rustbuild.toml: invalid path in 'libs': '{t}'"));
    }
    if t.starts_with('-') || t.starts_with('/') || t.contains(['/', '\\', ':', '"', '\'']) {
        return Err(format!("rustbuild.toml: invalid library name '{t}'"));
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
    {
        return Err(format!("rustbuild.toml: invalid characters in library '{t}'"));
    }
    Ok(())
}

fn validate_manifest_define(val: &str) -> Result<(), String> {
    let t = val.trim();
    if t.is_empty() {
        return Err("rustbuild.toml: empty entry in 'defines'".into());
    }
    validate_no_shell_meta(t, "defines")?;
    if t.starts_with('-') || t.starts_with('/') || t.chars().any(char::is_whitespace) {
        return Err(format!("rustbuild.toml: invalid define '{t}'"));
    }
    if t.contains(['"', '\'', '\\']) {
        return Err(format!("rustbuild.toml: unsupported quote/escape in define '{t}'"));
    }
    Ok(())
}

fn validate_manifest_std(val: &str) -> Result<String, String> {
    let t = val.trim();
    validate_no_shell_meta(t, "std")?;
    let low = t.to_ascii_lowercase();
    match low.as_str() {
        "c89" | "c99" | "c11" | "c17" | "c23" | "clatest" | "c++11" | "c++14" | "c++17"
        | "c++20" | "c++23" | "c++latest" => Ok(low),
        _ => Err(format!(
            "rustbuild.toml: unsupported 'std' value '{t}' (expected e.g. c++20, c++17, c++23, c17)"
        )),
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        return Err(format!("unsupported escape sequence '\\{other}' in TOML string"));
                    }
                    None => return Err("unterminated escape in TOML string".into()),
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.to_string());
    }
    Err(format!("expected quoted TOML string, got '{t}'"))
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let t = raw.trim();
    let inner = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("expected TOML array '[...]', got '{t}'"))?;

    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if in_double {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => {
                    in_double = true;
                    cur.push(ch);
                }
                '\'' => {
                    in_single = true;
                    cur.push(ch);
                }
                ',' => {
                    let piece = cur.trim();
                    if !piece.is_empty() {
                        items.push(parse_toml_string(piece)?);
                    }
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
    }
    if in_double || in_single {
        return Err("unterminated string inside TOML array".into());
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail)?);
    }
    Ok(items)
}

fn bracket_balance(s: &str) -> i32 {
    let mut depth = 0i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in s.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
        }
    }
    depth
}

/// Pure-Rust zero-dependency parser for `rustbuild.toml`.
///
/// Fail-closed validation rejects empty names, path traversal (`..`), UNC/NT-device paths,
/// and shell metacharacters (`;`, `|`, `&`, `` ` ``, `$`, `>`, `<`).
pub fn parse_rustbuild_toml(raw: &str) -> Result<BuildManifest, String> {
    let text = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut name: Option<String> = None;
    let mut sources: Vec<String> = Vec::new();
    let mut include_dirs: Vec<String> = Vec::new();
    let mut libs: Vec<String> = Vec::new();
    let mut defines: Vec<String> = Vec::new();
    let mut std_ver = "c++20".to_string();
    let mut static_crt = true;

    let lines: Vec<&str> = text.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let stripped = strip_toml_comment(lines[idx]).trim();
        idx += 1;
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            let sec = stripped[1..stripped.len() - 1].trim().to_ascii_lowercase();
            if matches!(sec.as_str(), "project" | "build" | "package") {
                continue;
            }
            return Err(format!("rustbuild.toml: unsupported section '[{sec}]'"));
        }
        let Some((raw_key, raw_val_first)) = stripped.split_once('=') else {
            return Err(format!("rustbuild.toml: expected 'key = value', got '{stripped}'"));
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let mut val_buf = raw_val_first.trim().to_string();
        if val_buf.starts_with('[') {
            while bracket_balance(&val_buf) > 0 {
                if idx >= lines.len() {
                    return Err(format!(
                        "rustbuild.toml: unterminated array for key '{key}'"
                    ));
                }
                let next_part = strip_toml_comment(lines[idx]).trim();
                idx += 1;
                if !next_part.is_empty() {
                    val_buf.push(' ');
                    val_buf.push_str(next_part);
                }
            }
        }

        match key.as_str() {
            "name" => {
                let v = parse_toml_string(&val_buf)?;
                validate_manifest_name(&v)?;
                name = Some(v);
            }
            "sources" => {
                let arr = parse_toml_string_array(&val_buf)?;
                for item in &arr {
                    validate_manifest_rel_path(item, "sources")?;
                }
                sources = arr;
            }
            "include_dirs" => {
                let arr = parse_toml_string_array(&val_buf)?;
                for item in &arr {
                    validate_manifest_rel_path(item, "include_dirs")?;
                }
                include_dirs = arr;
            }
            "libs" => {
                let arr = parse_toml_string_array(&val_buf)?;
                for item in &arr {
                    validate_manifest_lib(item)?;
                }
                libs = arr;
            }
            "defines" => {
                let arr = parse_toml_string_array(&val_buf)?;
                for item in &arr {
                    validate_manifest_define(item)?;
                }
                defines = arr;
            }
            "std" => {
                let v = parse_toml_string(&val_buf)?;
                std_ver = validate_manifest_std(&v)?;
            }
            "static_crt" => match val_buf.trim() {
                "true" => static_crt = true,
                "false" => static_crt = false,
                other => {
                    return Err(format!(
                        "rustbuild.toml: expected boolean for 'static_crt', got '{other}'"
                    ));
                }
            },
            other => {
                return Err(format!("rustbuild.toml: unknown key '{other}'"));
            }
        }
    }

    let final_name = name.ok_or_else(|| "rustbuild.toml: missing required 'name' field".to_string())?;
    validate_manifest_name(&final_name)?;

    Ok(BuildManifest {
        name: final_name,
        sources,
        include_dirs,
        libs,
        defines,
        std: std_ver,
        static_crt,
    })
}

fn resolve_abs_local_path(p: &Path) -> Result<PathBuf, String> {
    let raw = p.to_string_lossy();
    if raw.trim().is_empty() {
        return Err("empty path".into());
    }
    if is_unc_or_nt_device_str(&raw) {
        return Err(format!("UNC / NT-device path rejected: {}", p.display()));
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("path traversal ('..') rejected: {}", p.display()));
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to read current working directory: {e}"))?
            .join(p)
    };
    if !is_local_drive_path(&abs) {
        return Err(format!("non-local drive path rejected: {}", abs.display()));
    }
    Ok(abs)
}

fn sanitize_project_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else if ch.is_whitespace() || ch == '.' {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(['_', '-']);
    if trimmed.is_empty() {
        "hello".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Initializes a starter zero-CMake project in `dir` with `rustbuild.toml` (and `src/main.cpp`
/// if absent), verifying zero NTFS reparse points / junctions across the full path chain.
pub fn init_rustbuild_project(dir: &Path) -> Result<PathBuf, String> {
    let abs_dir = resolve_abs_local_path(dir)?;
    if !has_no_reparse_in_chain(&abs_dir) {
        return Err(format!(
            "refusing to initialize project through reparse point / junction: {}",
            abs_dir.display()
        ));
    }
    fs::create_dir_all(&abs_dir)
        .map_err(|e| format!("create project directory {}: {e}", abs_dir.display()))?;
    if !has_no_reparse_in_chain(&abs_dir) {
        return Err(format!(
            "reparse point detected after directory creation: {}",
            abs_dir.display()
        ));
    }

    let manifest_path = abs_dir.join("rustbuild.toml");
    if !has_no_reparse_in_chain(&manifest_path) {
        return Err(format!(
            "refusing to write manifest through reparse point: {}",
            manifest_path.display()
        ));
    }
    if manifest_path.exists() {
        return Err(format!(
            "rustbuild.toml already exists at {}",
            manifest_path.display()
        ));
    }

    let src_dir = abs_dir.join("src");
    if !has_no_reparse_in_chain(&src_dir) {
        return Err(format!(
            "refusing to create src directory through reparse point: {}",
            src_dir.display()
        ));
    }
    fs::create_dir_all(&src_dir)
        .map_err(|e| format!("create src directory {}: {e}", src_dir.display()))?;

    let proj_name = abs_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(sanitize_project_name)
        .unwrap_or_else(|| "hello".to_string());

    let toml_body = format!(
        "# RustWin Native Zero-CMake Project Manifest\n\
         # Build directly with: rustwin build --release --run\n\
         name = \"{proj_name}\"\n\
         sources = [\"src/main.cpp\"]\n\
         include_dirs = []\n\
         libs = []\n\
         defines = []\n\
         std = \"c++20\"\n\
         static_crt = true\n"
    );
    fs::write(&manifest_path, toml_body)
        .map_err(|e| format!("write {}: {e}", manifest_path.display()))?;

    let main_cpp = src_dir.join("main.cpp");
    if !main_cpp.exists() {
        if !has_no_reparse_in_chain(&main_cpp) {
            return Err(format!(
                "refusing to write starter source through reparse point: {}",
                main_cpp.display()
            ));
        }
        let cpp_body = "\
#include <iostream>

int main() {
    std::cout << \"Hello from RustWin native zero-CMake builder!\" << std::endl;
    return 0;
}
";
        fs::write(&main_cpp, cpp_body)
            .map_err(|e| format!("write {}: {e}", main_cpp.display()))?;
    }

    Ok(manifest_path)
}

// ---------------------------------------------------------------------------
// Direct Zero-CMake `.exe` Builder (`run_build`)
// ---------------------------------------------------------------------------

/// Options controlling `run_build`.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub input: PathBuf,
    pub output: Option<PathBuf>,
    pub release: bool,
    pub run: bool,
    pub static_crt: bool,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            input: PathBuf::from("."),
            output: None,
            release: false,
            run: false,
            static_crt: true,
        }
    }
}

/// Structured outcome of a zero-CMake compilation (and optional `--run` execution).
#[derive(Debug, Clone)]
pub struct BuildResult {
    pub output_exe: PathBuf,
    pub compiler_used: String,
    pub language: String,
    pub elapsed_ms: u64,
    pub command_line: String,
    pub compiler_stdout: String,
    pub compiler_stderr: String,
    pub run_exit_code: Option<i32>,
    pub run_stdout: Option<String>,
    pub run_stderr: Option<String>,
}

impl BuildResult {
    /// Serializes build output to clean, escaped JSON.
    pub fn to_json(&self) -> String {
        let run_code = match self.run_exit_code {
            Some(c) => c.to_string(),
            None => "null".to_string(),
        };
        let opt_str = |s: &Option<String>| match s {
            Some(v) => format!("\"{}\"", json_escape(v)),
            None => "null".to_string(),
        };
        format!(
            "{{\"ok\":true,\"output_exe\":\"{}\",\"compiler_used\":\"{}\",\"language\":\"{}\",\"elapsed_ms\":{},\"command_line\":\"{}\",\"compiler_stdout\":\"{}\",\"compiler_stderr\":\"{}\",\"run_exit_code\":{run_code},\"run_stdout\":{},\"run_stderr\":{}}}",
            json_escape(&self.output_exe.to_string_lossy()),
            json_escape(&self.compiler_used),
            json_escape(&self.language),
            self.elapsed_ms,
            json_escape(&self.command_line),
            json_escape(&self.compiler_stdout),
            json_escape(&self.compiler_stderr),
            opt_str(&self.run_stdout),
            opt_str(&self.run_stderr),
        )
    }
}

fn is_c_ext(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("c"))
}

fn is_cpp_ext(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            e.eq_ignore_ascii_case("cpp")
                || e.eq_ignore_ascii_case("cc")
                || e.eq_ignore_ascii_case("cxx")
        })
}

fn is_c_or_cpp_ext(p: &Path) -> bool {
    is_c_ext(p) || is_cpp_ext(p)
}

fn is_rust_ext(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
}

fn collect_c_cpp_sources_in_dir(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut scan = |d: &Path| {
        if !d.is_dir() || !has_no_reparse_in_chain(d) {
            return;
        }
        if let Ok(rd) = fs::read_dir(d) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() && is_c_or_cpp_ext(&p) && has_no_reparse_in_chain(&p) {
                    found.push(p);
                }
            }
        }
    };
    scan(&dir.join("src"));
    scan(dir);
    found.sort();
    found
}

fn prepare_output_path(output: &Path) -> Result<PathBuf, String> {
    let abs = resolve_abs_local_path(output)?;
    if !has_no_reparse_in_chain(&abs) {
        return Err(format!(
            "refusing to write build output through reparse point: {}",
            abs.display()
        ));
    }
    if let Some(parent) = abs.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create output directory {}: {e}", parent.display()))?;
        if !has_no_reparse_in_chain(parent) {
            return Err(format!(
                "reparse point detected in output parent directory: {}",
                parent.display()
            ));
        }
    }
    Ok(abs)
}

fn parse_cargo_package_name(cargo_toml: &Path) -> Option<String> {
    let raw = fs::read_to_string(cargo_toml).ok()?;
    let mut in_pkg_or_bin = false;
    for line in raw.lines() {
        let stripped = strip_toml_comment(line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') {
            in_pkg_or_bin = stripped == "[package]" || stripped == "[[bin]]";
            continue;
        }
        if in_pkg_or_bin
            && let Some((k, v)) = stripped.split_once('=')
            && k.trim() == "name"
            && let Ok(name) = parse_toml_string(v)
            && !name.trim().is_empty()
        {
            return Some(name);
        }
    }
    None
}

fn format_cmd_preview(exe: &Path, args: &[OsString]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    let quote_if_needed = |s: &str| {
        if s.contains(' ') {
            format!("\"{s}\"")
        } else {
            s.to_string()
        }
    };
    parts.push(quote_if_needed(&exe.to_string_lossy()));
    for a in args {
        parts.push(quote_if_needed(&a.to_string_lossy()));
    }
    parts.join(" ")
}

fn map_msvc_std(std_ver: &str, is_cpp: bool) -> &'static str {
    let low = std_ver.to_ascii_lowercase();
    if is_cpp {
        match low.as_str() {
            "c++14" | "c++11" => "/std:c++14",
            "c++17" => "/std:c++17",
            "c++23" | "c++latest" => "/std:c++latest",
            _ => "/std:c++20",
        }
    } else {
        match low.as_str() {
            "c11" => "/std:c11",
            "c23" | "clatest" => "/std:clatest",
            _ => "/std:c17",
        }
    }
}

fn map_gnu_std(std_ver: &str, is_cpp: bool) -> &'static str {
    let low = std_ver.to_ascii_lowercase();
    if is_cpp {
        match low.as_str() {
            "c++11" => "-std=c++11",
            "c++14" => "-std=c++14",
            "c++17" => "-std=c++17",
            "c++23" | "c++latest" => "-std=c++23",
            _ => "-std=c++20",
        }
    } else {
        match low.as_str() {
            "c89" => "-std=c89",
            "c99" => "-std=c99",
            "c11" => "-std=c11",
            "c23" | "clatest" => "-std=c23",
            _ => "-std=c17",
        }
    }
}

fn join_windows_env_paths(dirs: &[PathBuf]) -> OsString {
    let joined: Vec<String> = dirs.iter().map(|d| d.to_string_lossy().into_owned()).collect();
    OsString::from(joined.join(";"))
}

struct CppBuildPlan {
    work_dir: PathBuf,
    sources: Vec<PathBuf>,
    include_dirs: Vec<PathBuf>,
    libs: Vec<String>,
    defines: Vec<String>,
    std_ver: String,
    static_crt: bool,
    is_cpp: bool,
    output_exe: PathBuf,
}

fn compile_cpp_with_msvc(
    msvc: &MsvcToolchain,
    plan: &CppBuildPlan,
    release: bool,
) -> Result<(String, String, String, String), String> {
    if !msvc.has_complete_sdk() {
        return Err(
            "MSVC cl.exe was detected, but Windows Kits 10 SDK (ucrt/um/shared) was not found. \
             Install the 'Desktop development with C++' / Windows SDK workload in VS Build Tools."
                .into(),
        );
    }

    let seq = OBJ_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let obj_dir = std::env::temp_dir().join(format!(
        "rustwin-build-obj-{}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&obj_dir)
        .map_err(|e| format!("create temporary object dir {}: {e}", obj_dir.display()))?;

    let mut args: Vec<OsString> = vec![OsString::from("/nologo")];
    if plan.is_cpp {
        args.push(OsString::from("/EHsc"));
    }
    args.push(OsString::from(map_msvc_std(&plan.std_ver, plan.is_cpp)));

    if release {
        args.push(OsString::from("/O2"));
        args.push(OsString::from(if plan.static_crt { "/MT" } else { "/MD" }));
    } else {
        args.push(OsString::from("/Od"));
        args.push(OsString::from(if plan.static_crt { "/MT" } else { "/MD" }));
    }

    for inc in &plan.include_dirs {
        args.push(OsString::from(format!("/I{}", inc.display())));
    }
    for def in &plan.defines {
        args.push(OsString::from(format!("/D{def}")));
    }

    let mut fo_arg = format!("/Fo:{}\\", obj_dir.display());
    if fo_arg.ends_with(r"\\") {
        fo_arg.pop();
    }
    args.push(OsString::from(fo_arg));
    args.push(OsString::from(format!("/Fe:{}", plan.output_exe.display())));

    for src in &plan.sources {
        args.push(src.as_os_str().to_os_string());
    }

    if !plan.libs.is_empty() {
        args.push(OsString::from("/link"));
        for lib in &plan.libs {
            if lib.to_ascii_lowercase().ends_with(".lib") {
                args.push(OsString::from(lib));
            } else {
                args.push(OsString::from(format!("{lib}.lib")));
            }
        }
    }

    // Synthesize INCLUDE, LIB, and prepend cl.exe's bin directory to PATH so zero `vcvars64.bat` is needed!
    let include_env = join_windows_env_paths(&msvc.include_dirs);
    let lib_env = join_windows_env_paths(&msvc.lib_dirs);
    let mut path_env = OsString::new();
    if let Some(cl_bin_dir) = msvc.cl_exe.parent() {
        path_env.push(cl_bin_dir.as_os_str());
        if let Some(existing_path) = std::env::var_os("PATH") {
            path_env.push(";");
            path_env.push(existing_path);
        }
    }

    let preview = format_cmd_preview(&msvc.cl_exe, &args);
    let mut cmd = Command::new(&msvc.cl_exe);
    cmd.creation_flags(CREATE_NO_WINDOW)
        .current_dir(&plan.work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("INCLUDE", include_env)
        .env("LIB", lib_env)
        .args(&args);
    if !path_env.is_empty() {
        cmd.env("PATH", path_env);
    }

    let out = cmd.output();
    let _ = fs::remove_dir_all(&obj_dir);

    let out = out.map_err(|e| format!("failed to launch MSVC cl.exe: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        let diag = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit code {:?}", out.status.code())
        };
        return Err(format!("MSVC cl.exe compilation failed:\n{diag}"));
    }
    Ok((
        format!("MSVC cl.exe {}", msvc.version),
        preview,
        stdout,
        stderr,
    ))
}

fn compile_cpp_with_gnu_like(
    compiler_exe: &Path,
    label: &str,
    plan: &CppBuildPlan,
    release: bool,
) -> Result<(String, String, String, String), String> {
    let mut args: Vec<OsString> = Vec::new();
    args.push(OsString::from(map_gnu_std(&plan.std_ver, plan.is_cpp)));
    if release {
        args.push(OsString::from("-O2"));
    }
    for inc in &plan.include_dirs {
        args.push(OsString::from(format!("-I{}", inc.display())));
    }
    for def in &plan.defines {
        args.push(OsString::from(format!("-D{def}")));
    }
    for src in &plan.sources {
        args.push(src.as_os_str().to_os_string());
    }
    args.push(OsString::from("-o"));
    args.push(plan.output_exe.as_os_str().to_os_string());
    for lib in &plan.libs {
        let stem = lib
            .strip_suffix(".lib")
            .or_else(|| lib.strip_suffix(".LIB"))
            .unwrap_or(lib);
        args.push(OsString::from(format!("-l{stem}")));
    }

    let preview = format_cmd_preview(compiler_exe, &args);
    let out = Command::new(compiler_exe)
        .creation_flags(CREATE_NO_WINDOW)
        .current_dir(&plan.work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(&args)
        .output()
        .map_err(|e| format!("failed to launch {label}: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        let diag = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit code {:?}", out.status.code())
        };
        return Err(format!("{label} compilation failed:\n{diag}"));
    }
    Ok((label.to_string(), preview, stdout, stderr))
}

fn execute_built_exe(exe: &Path) -> Result<(i32, String, String), String> {
    if !exe.is_file() || !has_no_reparse_in_chain(exe) {
        return Err(format!(
            "refusing to execute missing or reparse output binary: {}",
            exe.display()
        ));
    }
    let work_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let out = Command::new(exe)
        .creation_flags(CREATE_NO_WINDOW)
        .current_dir(&work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to run {}: {e}", exe.display()))?;
    let code = out.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    Ok((code, stdout, stderr))
}

/// Compiles a single `.rs` / `.c` / `.cpp` file, a `Cargo.toml` crate, a `rustbuild.toml`
/// zero-CMake project, or a directory with `.c`/`.cpp` files directly into a standalone `.exe`.
pub fn run_build(opts: &BuildOptions) -> Result<BuildResult, String> {
    let t0 = Instant::now();
    let abs_input = resolve_abs_local_path(&opts.input)?;
    if !abs_input.exists() {
        return Err(format!("build input not found: {}", abs_input.display()));
    }
    if !has_no_reparse_in_chain(&abs_input) {
        return Err(format!(
            "refusing to build through reparse point / junction: {}",
            abs_input.display()
        ));
    }

    let tc = detect_toolchains();

    // Mode 1: Single `.rs` file -> `rustc`
    if abs_input.is_file() && is_rust_ext(&abs_input) {
        let rustc = tc.rustc.ok_or_else(|| {
            "rustc.exe not found — install Rustup (`rustwin` Dream Suite -> Coding Lite -> Rustup)"
                .to_string()
        })?;
        let default_out = abs_input.with_extension("exe");
        let output_exe = prepare_output_path(opts.output.as_deref().unwrap_or(&default_out))?;

        let mut args: Vec<OsString> = vec![abs_input.as_os_str().to_os_string()];
        if opts.release {
            args.push(OsString::from("-O"));
            args.push(OsString::from("-C"));
            args.push(OsString::from("target-feature=+crt-static"));
        }
        args.push(OsString::from("-o"));
        args.push(output_exe.as_os_str().to_os_string());

        let preview = format_cmd_preview(&rustc, &args);
        let out = Command::new(&rustc)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .args(&args)
            .output()
            .map_err(|e| format!("failed to launch rustc: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !out.status.success() {
            let diag = if !stderr.is_empty() { stderr } else { stdout };
            return Err(format!("rustc compilation failed:\n{diag}"));
        }
        if !output_exe.is_file() {
            return Err(format!(
                "rustc succeeded but output binary is missing: {}",
                output_exe.display()
            ));
        }

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let (run_exit_code, run_stdout, run_stderr) = if opts.run {
            let (c, so, se) = execute_built_exe(&output_exe)?;
            (Some(c), Some(so), Some(se))
        } else {
            (None, None, None)
        };
        return Ok(BuildResult {
            output_exe,
            compiler_used: "rustc".into(),
            language: "rust".into(),
            elapsed_ms,
            command_line: preview,
            compiler_stdout: stdout,
            compiler_stderr: stderr,
            run_exit_code,
            run_stdout,
            run_stderr,
        });
    }

    // Mode 2: Directory containing `Cargo.toml` -> `cargo build [--release]`
    if abs_input.is_dir() && abs_input.join("Cargo.toml").is_file() {
        let cargo = tc.cargo.ok_or_else(|| {
            "cargo.exe not found — install Rustup (`rustwin` Dream Suite -> Coding Lite -> Rustup)"
                .to_string()
        })?;
        let cargo_toml = abs_input.join("Cargo.toml");
        if !has_no_reparse_in_chain(&cargo_toml) {
            return Err(format!(
                "refusing to read Cargo.toml through reparse point: {}",
                cargo_toml.display()
            ));
        }
        let mut args: Vec<OsString> = vec![OsString::from("build")];
        if opts.release {
            args.push(OsString::from("--release"));
        }
        let preview = format_cmd_preview(&cargo, &args);
        let out = Command::new(&cargo)
            .creation_flags(CREATE_NO_WINDOW)
            .current_dir(&abs_input)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .args(&args)
            .output()
            .map_err(|e| format!("failed to launch cargo: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !out.status.success() {
            let diag = if !stderr.is_empty() { stderr } else { stdout };
            return Err(format!("cargo build failed:\n{diag}"));
        }

        let profile_dir = abs_input
            .join("target")
            .join(if opts.release { "release" } else { "debug" });
        let mut built_exe = parse_cargo_package_name(&cargo_toml)
            .map(|n| profile_dir.join(format!("{n}.exe")))
            .filter(|p| p.is_file());
        if built_exe.is_none()
            && profile_dir.is_dir()
            && let Ok(rd) = fs::read_dir(&profile_dir)
        {
            built_exe = rd
                .flatten()
                .map(|e| e.path())
                .find(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                });
        }
        let built_exe = built_exe.ok_or_else(|| {
            format!(
                "cargo build succeeded, but no output .exe was found in {}",
                profile_dir.display()
            )
        })?;

        let output_exe = if let Some(ref custom_out) = opts.output {
            let dest = prepare_output_path(custom_out)?;
            fs::copy(&built_exe, &dest).map_err(|e| {
                format!(
                    "copy {} -> {} failed: {e}",
                    built_exe.display(),
                    dest.display()
                )
            })?;
            dest
        } else {
            built_exe
        };

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let (run_exit_code, run_stdout, run_stderr) = if opts.run {
            let (c, so, se) = execute_built_exe(&output_exe)?;
            (Some(c), Some(so), Some(se))
        } else {
            (None, None, None)
        };
        return Ok(BuildResult {
            output_exe,
            compiler_used: "cargo".into(),
            language: "rust".into(),
            elapsed_ms,
            command_line: preview,
            compiler_stdout: stdout,
            compiler_stderr: stderr,
            run_exit_code,
            run_stdout,
            run_stderr,
        });
    }

    // Mode 3: Single C/C++ file, `rustbuild.toml` project, or directory containing `.c`/`.cpp` files.
    let plan = if abs_input.is_file() {
        if !is_c_or_cpp_ext(&abs_input) {
            return Err(format!(
                "unsupported source file '{}' (expected .rs, .c, .cpp, .cc, .cxx, or a project directory)",
                abs_input.display()
            ));
        }
        let is_cpp = !is_c_ext(&abs_input);
        let default_out = abs_input.with_extension("exe");
        let output_exe = prepare_output_path(opts.output.as_deref().unwrap_or(&default_out))?;
        let work_dir = abs_input
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        CppBuildPlan {
            work_dir,
            sources: vec![abs_input],
            include_dirs: Vec::new(),
            libs: Vec::new(),
            defines: Vec::new(),
            std_ver: if is_cpp { "c++20".into() } else { "c17".into() },
            static_crt: opts.static_crt,
            is_cpp,
            output_exe,
        }
    } else if abs_input.is_dir() {
        let manifest_path = abs_input.join("rustbuild.toml");
        if manifest_path.is_file() {
            if !has_no_reparse_in_chain(&manifest_path) {
                return Err(format!(
                    "refusing to read rustbuild.toml through reparse point: {}",
                    manifest_path.display()
                ));
            }
            let raw = fs::read_to_string(&manifest_path)
                .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
            let manifest = parse_rustbuild_toml(&raw)?;

            let sources = if manifest.sources.is_empty() {
                collect_c_cpp_sources_in_dir(&abs_input)
            } else {
                let mut resolved = Vec::with_capacity(manifest.sources.len());
                for rel in &manifest.sources {
                    let p = abs_input.join(rel);
                    if !p.is_file() {
                        return Err(format!("manifest source not found: {}", p.display()));
                    }
                    if !has_no_reparse_in_chain(&p) {
                        return Err(format!(
                            "refusing to compile manifest source through reparse point: {}",
                            p.display()
                        ));
                    }
                    resolved.push(p);
                }
                resolved
            };
            if sources.is_empty() {
                return Err(format!(
                    "no C/C++ source files found for project '{}'",
                    manifest.name
                ));
            }
            let mut include_dirs = Vec::with_capacity(manifest.include_dirs.len());
            for rel in &manifest.include_dirs {
                let p = abs_input.join(rel);
                if !has_no_reparse_in_chain(&p) {
                    return Err(format!(
                        "refusing include_dir through reparse point: {}",
                        p.display()
                    ));
                }
                include_dirs.push(p);
            }
            let is_cpp = sources.iter().any(|s| !is_c_ext(s));
            let default_out = abs_input.join(format!("{}.exe", manifest.name));
            let output_exe = prepare_output_path(opts.output.as_deref().unwrap_or(&default_out))?;
            CppBuildPlan {
                work_dir: abs_input,
                sources,
                include_dirs,
                libs: manifest.libs,
                defines: manifest.defines,
                std_ver: manifest.std,
                static_crt: manifest.static_crt && opts.static_crt,
                is_cpp,
                output_exe,
            }
        } else {
            let sources = collect_c_cpp_sources_in_dir(&abs_input);
            if sources.is_empty() {
                return Err(format!(
                    "no Cargo.toml, rustbuild.toml, or .c/.cpp sources found in {} (hint: run `rustwin build --init`)",
                    abs_input.display()
                ));
            }
            let is_cpp = sources.iter().any(|s| !is_c_ext(s));
            let name = abs_input
                .file_name()
                .and_then(|n| n.to_str())
                .map(sanitize_project_name)
                .unwrap_or_else(|| "app".to_string());
            let default_out = abs_input.join(format!("{name}.exe"));
            let output_exe = prepare_output_path(opts.output.as_deref().unwrap_or(&default_out))?;
            CppBuildPlan {
                work_dir: abs_input,
                sources,
                include_dirs: Vec::new(),
                libs: Vec::new(),
                defines: Vec::new(),
                std_ver: if is_cpp { "c++20".into() } else { "c17".into() },
                static_crt: opts.static_crt,
                is_cpp,
                output_exe,
            }
        }
    } else {
        return Err(format!(
            "input '{}' is neither a regular file nor a directory",
            abs_input.display()
        ));
    };

    let (compiler_used, command_line, compiler_stdout, compiler_stderr) =
        if let Some(ref msvc) = tc.msvc
            && msvc.has_complete_sdk()
        {
            compile_cpp_with_msvc(msvc, &plan, opts.release)?
        } else if plan.is_cpp
            && let Some(ref clang_pp) = tc.clang_pp
        {
            compile_cpp_with_gnu_like(clang_pp, "clang++", &plan, opts.release)?
        } else if !plan.is_cpp
            && let Some(ref clang) = tc.clang
        {
            compile_cpp_with_gnu_like(clang, "clang", &plan, opts.release)?
        } else if plan.is_cpp
            && let Some(ref gpp) = tc.gpp
        {
            compile_cpp_with_gnu_like(gpp, "g++", &plan, opts.release)?
        } else if !plan.is_cpp
            && let Some(ref gcc) = tc.gcc
        {
            compile_cpp_with_gnu_like(gcc, "gcc", &plan, opts.release)?
        } else if let Some(ref clang_pp) = tc.clang_pp {
            compile_cpp_with_gnu_like(clang_pp, "clang++", &plan, opts.release)?
        } else if let Some(ref gpp) = tc.gpp {
            compile_cpp_with_gnu_like(gpp, "g++", &plan, opts.release)?
        } else if let Some(ref msvc) = tc.msvc {
            // Surface actionable SDK error when cl.exe exists without Windows Kits.
            compile_cpp_with_msvc(msvc, &plan, opts.release)?
        } else {
            return Err(
                "no C/C++ compiler found (install Visual Studio 2022 Build Tools C++ or LLVM/Clang — no CMake required!)"
                    .into(),
            );
        };

    if !plan.output_exe.is_file() {
        return Err(format!(
            "{compiler_used} exited 0 but output binary is missing: {}",
            plan.output_exe.display()
        ));
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let (run_exit_code, run_stdout, run_stderr) = if opts.run {
        let (c, so, se) = execute_built_exe(&plan.output_exe)?;
        (Some(c), Some(so), Some(se))
    } else {
        (None, None, None)
    };

    Ok(BuildResult {
        output_exe: plan.output_exe,
        compiler_used,
        language: if plan.is_cpp { "c++".into() } else { "c".into() },
        elapsed_ms,
        command_line,
        compiler_stdout,
        compiler_stderr,
        run_exit_code,
        run_stdout,
        run_stderr,
    })
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static BUILDER_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_builder_dir(tag: &str) -> PathBuf {
        let seq = BUILDER_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rustwin-builder-test-{tag}-{}-{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn parse_rustbuild_toml_valid_and_multiline_arrays() {
        let raw = r#"
# Example zero-CMake manifest
[build]
name = "demo_app"
sources = [
    "src/main.cpp",
    "src/util.cpp", # trailing comment
]
include_dirs = ["include", 'third_party/inc']
libs = ["user32", "gdi32.lib"]
defines = ["UNICODE", "APP_VER=2"]
std = "c++20"
static_crt = true
"#;
        let m = parse_rustbuild_toml(raw).expect("valid rustbuild.toml should parse");
        assert_eq!(m.name, "demo_app");
        assert_eq!(m.sources, vec!["src/main.cpp", "src/util.cpp"]);
        assert_eq!(m.include_dirs, vec!["include", "third_party/inc"]);
        assert_eq!(m.libs, vec!["user32", "gdi32.lib"]);
        assert_eq!(m.defines, vec!["UNICODE", "APP_VER=2"]);
        assert_eq!(m.std, "c++20");
        assert!(m.static_crt);

        // Minimal manifest uses sensible defaults
        let min = parse_rustbuild_toml("name = \"tiny\"\n").expect("minimal manifest");
        assert_eq!(min.name, "tiny");
        assert!(min.sources.is_empty());
        assert_eq!(min.std, "c++20");
        assert!(min.static_crt);
    }

    #[test]
    fn parse_rustbuild_toml_rejects_empty_traversal_unc_nt_device_and_shell_meta() {
        // Empty / missing name
        assert!(parse_rustbuild_toml("").is_err());
        assert!(parse_rustbuild_toml("name = \"\"\n").is_err());
        assert!(parse_rustbuild_toml("name = \"   \"\n").is_err());
        assert!(parse_rustbuild_toml("name = \"../evil\"\n").is_err());

        // Path traversal (`..`) in sources & include_dirs
        for bad_path in [
            "../secret.cpp",
            r"..\secret.cpp",
            "src/../../evil.cpp",
            r"src\..\evil.cpp",
            "..",
        ] {
            let toml_src = format!("name = \"ok\"\nsources = ['{bad_path}']\n");
            assert!(
                parse_rustbuild_toml(&toml_src).is_err(),
                "must reject traversal source '{bad_path}'"
            );
            let toml_inc = format!("name = \"ok\"\ninclude_dirs = ['{bad_path}']\n");
            assert!(
                parse_rustbuild_toml(&toml_inc).is_err(),
                "must reject traversal include_dir '{bad_path}'"
            );
        }

        // UNC and NT-device paths
        for bad_unc in [
            r"\\evil-server\share\a.cpp",
            "//evil-server/share/a.cpp",
            r"\\?\C:\Windows\win.ini",
            r"\\.\pipe\evil",
            r"\??\C:\evil.cpp",
        ] {
            let toml = format!("name = \"ok\"\nsources = ['{bad_unc}']\n");
            assert!(
                parse_rustbuild_toml(&toml).is_err(),
                "must reject UNC/NT-device path '{bad_unc}'"
            );
        }

        // Shell metacharacters: `;`, `|`, `&`, `` ` ``, `$`, `>`, `<`
        for meta in [";", "|", "&", "`", "$", ">", "<"] {
            let bad_name = format!("name = \"app{meta}calc\"\n");
            assert!(
                parse_rustbuild_toml(&bad_name).is_err(),
                "must reject shell meta '{meta}' in name"
            );
            let bad_src = format!("name = \"ok\"\nsources = ['src/a{meta}b.cpp']\n");
            assert!(
                parse_rustbuild_toml(&bad_src).is_err(),
                "must reject shell meta '{meta}' in sources"
            );
            let bad_lib = format!("name = \"ok\"\nlibs = ['user32{meta}evil']\n");
            assert!(
                parse_rustbuild_toml(&bad_lib).is_err(),
                "must reject shell meta '{meta}' in libs"
            );
            let bad_def = format!("name = \"ok\"\ndefines = ['FOO{meta}BAR']\n");
            assert!(
                parse_rustbuild_toml(&bad_def).is_err(),
                "must reject shell meta '{meta}' in defines"
            );
        }
    }

    #[test]
    fn detect_toolchains_executes_cleanly_and_returns_valid_json() {
        let report = detect_toolchains();
        let json = report.to_json();
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"zero_cmake_ready\":"));
        assert!(json.contains("\"msvc\":"));
        assert!(json.contains("\"rustc\":"));
        assert!(json.contains("\"cmake\":"));
        assert!(json.contains("\"summary_en\":"));
        assert!(json.contains("\"summary_ru\":"));
        assert!(!report.summary_line(false).is_empty());
        assert!(!report.summary_line(true).is_empty());
    }

    #[test]
    fn init_rustbuild_project_creates_valid_manifest_and_starter_source() {
        let dir = temp_builder_dir("init");
        let _ = fs::remove_dir_all(&dir);

        let manifest_path = init_rustbuild_project(&dir).expect("init should succeed");
        assert!(manifest_path.is_file());
        assert!(dir.join("src").join("main.cpp").is_file());

        let raw = fs::read_to_string(&manifest_path).expect("read generated rustbuild.toml");
        let parsed = parse_rustbuild_toml(&raw).expect("generated manifest must parse cleanly");
        assert_eq!(parsed.sources, vec!["src/main.cpp"]);
        assert_eq!(parsed.std, "c++20");
        assert!(parsed.static_crt);

        // Second init refuses to overwrite existing manifest
        assert!(init_rustbuild_project(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_e2e_compiles_and_runs_temp_hello_rs() {
        let tc = detect_toolchains();
        if tc.rustc.is_none() {
            return;
        }

        let dir = temp_builder_dir("hello-rs");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let src = dir.join("hello.rs");
        let out_exe = dir.join("hello.exe");
        fs::write(&src, "fn main() { println!(\"rustwin-zero-cmake-rs-ok\"); }\n")
            .expect("write hello.rs");

        let res = run_build(&BuildOptions {
            input: src,
            output: Some(out_exe.clone()),
            release: false,
            run: true,
            static_crt: true,
        })
        .expect("run_build should compile and run hello.rs");

        assert_eq!(res.output_exe, out_exe);
        assert!(res.output_exe.is_file());
        assert_eq!(res.compiler_used, "rustc");
        assert_eq!(res.run_exit_code, Some(0));
        assert!(
            res.run_stdout
                .as_deref()
                .is_some_and(|s| s.contains("rustwin-zero-cmake-rs-ok"))
        );
        let json = res.to_json();
        assert!(json.contains("\"ok\":true"));
        assert!(json.contains("\"run_exit_code\":0"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_e2e_compiles_and_runs_zero_cmake_cpp_project() {
        let tc = detect_toolchains();
        if !tc.has_c_cpp_compiler() {
            return;
        }

        let dir = temp_builder_dir("hello-cpp");
        let _ = fs::remove_dir_all(&dir);
        let _ = init_rustbuild_project(&dir).expect("init C++ starter project");

        let res = run_build(&BuildOptions {
            input: dir.clone(),
            output: None,
            release: true,
            run: true,
            static_crt: true,
        })
        .expect("run_build should compile and run zero-CMake C++ project");

        assert!(res.output_exe.is_file());
        assert_eq!(res.language, "c++");
        assert_eq!(res.run_exit_code, Some(0));
        assert!(
            res.run_stdout
                .as_deref()
                .is_some_and(|s| s.contains("Hello from RustWin native zero-CMake builder!"))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
