mod axml;
mod dex;
mod diff;
mod elf;
mod engines;
mod smali_cfg;
mod zip_ops;

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;
use md5::Md5;
use memchr::memmem;
use memmap2::Mmap;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_MMAP_BYTES: u64 = 128 * 1024 * 1024; // Avoid exhausting 32-bit address space on armeabi-v7a
#[cfg(target_pointer_width = "64")]
const MAX_ENGINE_MMAP_BYTES: u64 = 768 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_ENGINE_MMAP_BYTES: u64 = 128 * 1024 * 1024;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hash_file_impl(path: &str) -> Result<String, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;

    let mut md5 = Md5::new();
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut crc = crc32fast::Hasher::new();

    if meta.len() > 0 && meta.len() <= MAX_MMAP_BYTES {
        // SAFETY: File is opened read-only for single-pass hashing.
        if let Ok(mmap) = unsafe { Mmap::map(&file) } {
            let data = &mmap[..];
            md5.update(data);
            sha1.update(data);
            sha256.update(data);
            sha512.update(data);
            crc.update(data);
            return Ok(format!(
                "{:08x}|{}|{}|{}|{}",
                crc.finalize(),
                to_hex(&md5.finalize()),
                to_hex(&sha1.finalize()),
                to_hex(&sha256.finalize()),
                to_hex(&sha512.finalize())
            ));
        }
    }

    let mut reader = file;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        let chunk = &buf[..n];
        md5.update(chunk);
        sha1.update(chunk);
        sha256.update(chunk);
        sha512.update(chunk);
        crc.update(chunk);
    }

    Ok(format!(
        "{:08x}|{}|{}|{}|{}",
        crc.finalize(),
        to_hex(&md5.finalize()),
        to_hex(&sha1.finalize()),
        to_hex(&sha256.finalize()),
        to_hex(&sha512.finalize())
    ))
}

fn search_file_impl(path: &str, query: &str, match_case: bool, max_hits: usize) -> Result<String, String> {
    if query.is_empty() || max_hits == 0 {
        return Ok(String::new());
    }
    if !match_case && !query.is_ascii() {
        return Err("Non-ASCII case-insensitive search delegates to Java".to_string());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if meta.len() == 0 || meta.len() > 16 * 1024 * 1024 {
        return Err("File empty or exceeds search cap".to_string());
    }
    // SAFETY: Read-only mmap bounded to <= 16 MiB.
    let mmap = unsafe { Mmap::map(&file) }.map_err(|e| e.to_string())?;
    let data = &mmap[..];

    // Binary guard: abort on NUL byte inside first 4 KiB
    let head = &data[..data.len().min(4096)];
    if memchr::memchr(0, head).is_some() {
        return Ok(String::new());
    }

    let mut out = String::new();
    let mut hits = 0usize;

    if match_case {
        let finder = memmem::Finder::new(query.as_bytes());
        // Single-pass SIMD fast reject: skip 99% of non-matching files without splitting lines.
        if finder.find(data).is_none() {
            return Ok(String::new());
        }
        let mut line_no = 1usize;
        for line in data.split(|&b| b == b'\n') {
            if line_no > 20_000 { break; }
            if line.len() >= query.len() && finder.find(line).is_some() {
                let s = String::from_utf8_lossy(line).trim().to_string();
                let snippet = if s.chars().count() > 140 {
                    let truncated: String = s.chars().take(140).collect();
                    format!("{truncated}\u{2026}")
                } else {
                    s
                };
                let _ = writeln!(out, "{line_no}\t{snippet}");
                hits += 1;
                if hits >= max_hits { break; }
            }
            line_no += 1;
        }
    } else {
        let q_lower = query.to_ascii_lowercase();
        let q_bytes = q_lower.as_bytes();
        let q_len = q_bytes.len();
        let first_lo = q_bytes[0];
        let first_hi = first_lo.to_ascii_uppercase();
        // Whole-file SIMD fast reject before splitting lines.
        if first_lo == first_hi {
            if memchr::memchr(first_lo, data).is_none() {
                return Ok(String::new());
            }
        } else if memchr::memchr2(first_lo, first_hi, data).is_none() {
            return Ok(String::new());
        }
        let finder = memmem::Finder::new(q_bytes);
        let mut lower_buf = Vec::with_capacity(512);
        let mut line_no = 1usize;
        for line in data.split(|&b| b == b'\n') {
            if line_no > 20_000 { break; }
            if line.len() < q_len {
                line_no += 1;
                continue;
            }
            // Per-line SIMD skip: avoid lowercasing lines that lack the first byte.
            if first_lo == first_hi {
                if memchr::memchr(first_lo, line).is_none() {
                    line_no += 1;
                    continue;
                }
            } else if memchr::memchr2(first_lo, first_hi, line).is_none() {
                line_no += 1;
                continue;
            }
            lower_buf.clear();
            lower_buf.extend(line.iter().map(|b| b.to_ascii_lowercase()));
            if finder.find(&lower_buf).is_some() {
                let s = String::from_utf8_lossy(line).trim().to_string();
                let snippet = if s.chars().count() > 140 {
                    let truncated: String = s.chars().take(140).collect();
                    format!("{truncated}\u{2026}")
                } else {
                    s
                };
                let _ = writeln!(out, "{line_no}\t{snippet}");
                hits += 1;
                if hits >= max_hits { break; }
            }
            line_no += 1;
        }
    }

    Ok(out)
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeHashAll<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let path_str = p.to_string_lossy();
    match hash_file_impl(&path_str) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeSearchFile<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    query: JString<'local>,
    match_case: jboolean,
    max_hits: jint,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let Ok(q) = env.get_string(&query) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let q_str = q.to_string_lossy();
    let cap = max_hits.max(0) as usize;
    match search_file_impl(&p_str, &q_str, match_case != 0, cap) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeInspectElf<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    max_syms: jint,
    max_strs: jint,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() == 0 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    let name = Path::new(p_str.as_ref())
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "binary.so".to_string());
    match elf::inspect_elf(&mmap[..], &name, max_syms.max(1) as usize, max_strs.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeScanApkDexSummary<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    max_per_kind: jint,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() == 0 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match dex::scan_apk_or_dex(&mmap[..], max_per_kind.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeAuditApk16KbElf<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() == 0 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); };
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match dex::audit_apk_16kb_elf(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeBuildSmaliFlowDot<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    smali_path: JString<'local>,
    raw_smali: JString<'local>,
    method_name: JString<'local>,
) -> jstring {
    let Ok(mn) = env.get_string(&method_name) else { return std::ptr::null_mut(); };
    let method_str = mn.to_string_lossy();
    let res = if !raw_smali.is_null() {
        let Ok(raw) = env.get_string(&raw_smali) else { return std::ptr::null_mut(); };
        let s = raw.to_string_lossy();
        smali_cfg::build_smali_flow_dot(s.as_bytes(), &method_str)
    } else if !smali_path.is_null() {
        let Ok(sp) = env.get_string(&smali_path) else { return std::ptr::null_mut(); };
        let p_str = sp.to_string_lossy();
        let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
        let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
        if meta.len() == 0 || meta.len() > 32 * 1024 * 1024 { return std::ptr::null_mut(); }
        let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
        smali_cfg::build_smali_flow_dot(&mmap[..], &method_str)
    } else {
        return std::ptr::null_mut();
    };
    match res {
        Ok(dot) => env.new_string(&dot).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeSearchApkDexFast<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    query: JString<'local>,
    mode: jint,
    match_case: jboolean,
    max_hits: jint,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let Ok(q) = env.get_string(&query) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let q_str = q.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() == 0 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match dex::search_dex_or_apk_fast(&mmap[..], &q_str, mode.max(0) as u8, match_case != 0, max_hits.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeZipAlignApk<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    src_path: JString<'local>,
    dst_path: JString<'local>,
) -> jstring {
    let Ok(sp) = env.get_string(&src_path) else { return std::ptr::null_mut(); };
    let Ok(dp) = env.get_string(&dst_path) else { return std::ptr::null_mut(); };
    let src_str = sp.to_string_lossy();
    let dst_str = dp.to_string_lossy();
    let Ok(file) = File::open(src_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match zip_ops::zipalign_apk(&mmap[..], &dst_str) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeDupFingerprint<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    full_sha256: jboolean,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(mut file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    let len = meta.len();
    if full_sha256 != 0 {
        let mut sha256 = Sha256::new();
        if len > 0 && len <= MAX_MMAP_BYTES {
            if let Ok(mmap) = unsafe { Mmap::map(&file) } {
                sha256.update(&mmap[..]);
                return env.new_string(&to_hex(&sha256.finalize())).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut());
            }
        }
        let mut buf = [0u8; 65536];
        loop {
            let Ok(n) = file.read(&mut buf) else { return std::ptr::null_mut(); };
            if n == 0 { break; }
            sha256.update(&buf[..n]);
        }
        return env.new_string(&to_hex(&sha256.finalize())).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut());
    }
    // Fast 2-point partial fingerprint: first 8 KiB + last 8 KiB + size
    let mut sha = Sha256::new();
    let mut head = vec![0u8; (len.min(8192)) as usize];
    if file.read_exact(&mut head).is_err() { return std::ptr::null_mut(); }
    sha.update(&head);
    if len > 8192 {
        let tail_start = len.saturating_sub(8192);
        if file.seek(SeekFrom::Start(tail_start)).is_ok() {
            let mut tail = vec![0u8; (len - tail_start) as usize];
            if file.read_exact(&mut tail).is_ok() {
                sha.update(&tail);
            }
        }
    }
    sha.update(&len.to_le_bytes());
    env.new_string(&to_hex(&sha.finalize())).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeReadManifestQuick<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 8 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match axml::read_manifest_quick(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeDiffFiles<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    left_path: JString<'local>,
    right_path: JString<'local>,
    max_lines: jint,
) -> jstring {
    let Ok(lp) = env.get_string(&left_path) else { return std::ptr::null_mut(); };
    let Ok(rp) = env.get_string(&right_path) else { return std::ptr::null_mut(); };
    let Ok(lf) = File::open(lp.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(rf) = File::open(rp.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let (Ok(lm), Ok(rm)) = (lf.metadata(), rf.metadata()) else { return std::ptr::null_mut(); };
    if lm.len() > 32 * 1024 * 1024 || rm.len() > 32 * 1024 * 1024 { return std::ptr::null_mut(); }
    let Ok(lmap) = (unsafe { Mmap::map(&lf) }) else { return std::ptr::null_mut(); };
    let Ok(rmap) = (unsafe { Mmap::map(&rf) }) else { return std::ptr::null_mut(); };
    match diff::diff_byte_slices(&lmap[..], &rmap[..], max_lines.max(1000) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeScanApkEngines<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let Ok(file) = File::open(p.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match engines::scan_apk_engines(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_ap_1manager_util_nativecore_RustFastCore_nativeDumpEngineToDir<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
    engine_id: JString<'local>,
    out_dir: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let Ok(eid) = env.get_string(&engine_id) else { return std::ptr::null_mut(); };
    let Ok(od) = env.get_string(&out_dir) else { return std::ptr::null_mut(); };
    let Ok(file) = File::open(ap.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match engines::dump_engine_to_dir(&mmap[..], eid.to_string_lossy().as_ref(), od.to_string_lossy().as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}
