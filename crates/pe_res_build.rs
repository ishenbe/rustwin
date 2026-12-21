// Shared zero-dependency Win32 PE resource compiler (icon + VS_VERSION_INFO + Win11 asInvoker manifest).
// Included by each binary crate's `build.rs` with `FILE_DESC` and `ORIG_NAME`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(status) = Command::new("rc.exe").arg("/?").output()
        && (status.status.success() || !status.stdout.is_empty() || !status.stderr.is_empty())
    {
        return Some(PathBuf::from("rc.exe"));
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(rd) = fs::read_dir(kits_bin) {
        let mut versions: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for vdir in versions.into_iter().rev() {
            let cand = vdir.join("x64").join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn parse_ver_quad(ver: &str) -> (u16, u16, u16, u16) {
    let mut split = ver.splitn(2, '-');
    let base = split.next().unwrap_or(ver);
    let pre = split.next();
    let mut parts = base.split('.').filter_map(|p| p.parse::<u16>().ok());
    let v1 = parts.next().unwrap_or(0);
    let v2 = parts.next().unwrap_or(0);
    let v3 = parts.next().unwrap_or(0);
    let v4 = parts.next().unwrap_or_else(|| {
        pre.and_then(|s| s.rsplit('.').next())
            .and_then(|n| n.parse::<u16>().ok())
            .unwrap_or(0)
    });
    (v1, v2, v3, v4)
}

fn rc_escape_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "\\\\")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(&manifest_dir);
    let ico = repo_root
        .join("themes")
        .join("cosmic-carbon")
        .join("rustwin-os.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    println!("cargo:rerun-if-changed=../pe_res_build.rs");

    if !env::var("CARGO_CFG_WINDOWS").is_ok_and(|_| true) {
        return;
    }
    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=Windows SDK rc.exe not found; skipping PE .rsrc embedding");
        return;
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ver_str = env!("CARGO_PKG_VERSION");
    let (v1, v2, v3, v4) = parse_ver_quad(ver_str);

    let desc_xml = xml_escape(FILE_DESC);
    let orig_xml = xml_escape(ORIG_NAME);
    let manifest_path = out_dir.join("rustwin.manifest");
    let manifest_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{v1}.{v2}.{v3}.{v4}" processorArchitecture="amd64" name="Ishenbe.{orig_xml}" type="win32"/>
  <description>{desc_xml}</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#
    );
    fs::write(&manifest_path, manifest_xml).expect("write manifest");

    let icon_line = if ico.is_file() {
        format!("1 ICON \"{}\"\n", rc_escape_path(&ico))
    } else {
        String::new()
    };
    let file_flags = if ver_str.contains('-') { "0x2L" } else { "0x0L" };
    let rc_path = out_dir.join("rustwin.rc");
    let rc_body = format!(
        "{icon_line}1 24 \"{manifest}\"\n\
1 VERSIONINFO\n\
FILEVERSION {v1},{v2},{v3},{v4}\n\
PRODUCTVERSION {v1},{v2},{v3},{v4}\n\
FILEFLAGSMASK 0x3fL\n\
FILEFLAGS {file_flags}\n\
FILEOS 0x40004L\n\
FILETYPE 0x1L\n\
FILESUBTYPE 0x0L\n\
BEGIN\n\
  BLOCK \"StringFileInfo\"\n\
  BEGIN\n\
    BLOCK \"040904B0\"\n\
    BEGIN\n\
      VALUE \"CompanyName\", \"Ishenbe\\0\"\n\
      VALUE \"FileDescription\", \"{FILE_DESC}\\0\"\n\
      VALUE \"FileVersion\", \"{ver_str}\\0\"\n\
      VALUE \"InternalName\", \"{ORIG_NAME}\\0\"\n\
      VALUE \"LegalCopyright\", \"Apache-2.0 License - Ishenbe\\0\"\n\
      VALUE \"OriginalFilename\", \"{ORIG_NAME}\\0\"\n\
      VALUE \"ProductName\", \"RustWin OS\\0\"\n\
      VALUE \"ProductVersion\", \"{ver_str}\\0\"\n\
    END\n\
  END\n\
  BLOCK \"VarFileInfo\"\n\
  BEGIN\n\
    VALUE \"Translation\", 0x0409, 1200\n\
  END\n\
END\n",
        manifest = rc_escape_path(&manifest_path)
    );
    fs::write(&rc_path, rc_body).expect("write rc");

    let res_path = out_dir.join("rustwin.res");
    let out = Command::new(&rc_exe)
        .args(["/nologo", "/c", "65001", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .output()
        .expect("invoke rc.exe");
    if !out.status.success() {
        panic!(
            "rc.exe failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}
