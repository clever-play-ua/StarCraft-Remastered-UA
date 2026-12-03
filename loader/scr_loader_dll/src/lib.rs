//! scr_loader.dll — injected into StarCraft: Remastered x64 by scr_loader.exe.
//!
//! How the game opens a file (x64 build 1.23.10, samase_scarf test "12310g"; see ../README.md):
//!   open_file(out_file, path, params)            RVA 0x16a3f0
//!     -> file_exists(buf, 0x104, path, params)   RVA 0x1684e0, writes the resolved path into buf
//!     -> if buf is an ABSOLUTE path (X:\.. or \\..) the game opens it from disk with CreateFileW,
//!        otherwise it reads it from CASC.
//! So the whole mod support is one hook: if the requested path exists in a mod folder, file_exists writes the
//! absolute path of the mod file into buf and returns true; the game's own disk branch does the rest.
//!
//! The .text section is encrypted on disk and decrypted in memory at start, so the hook is installed from a
//! thread that waits until the code at the hooked addresses matches the expected bytes (also the version check).
//!
//! The hook is hand-made (whack's patch_exe failed: it VirtualProtects the whole image at once and this
//! protected exe refuses that with ERROR_INVALID_PARAMETER). file_exists starts with 21 position-independent
//! bytes (push rbp/rbx/rsi/rdi/r12-r15; lea rbp,[rsp-0x308]): they are copied to a trampoline that jumps back
//! to file_exists+21, and the start is replaced with `jmp [rip+0]; dq hook`.

use std::collections::HashMap;
use std::ffi::{c_void, CStr};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{BOOL, HINSTANCE, TRUE};
use windows_sys::Win32::System::Diagnostics::Debug::{FlushInstructionCache, ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualProtect, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Preferred image base of StarCraft.exe x64; addresses below are written against it.
const EXE_BASE: usize = 0x1_4000_0000;
const FILE_EXISTS: usize = 0x1_4016_84e0;

type FileExistsFn = unsafe extern "C" fn(*mut u8, usize, *const u8, *const c_void) -> u8;

/// file_exists prologue (build 1.23.10.13515): push rbp; push rbx; push rsi; push rdi; push r12; push r13;
/// push r14; push r15; lea rbp,[rsp-0x308]. Also part of the version check (another hook there = refuse).
const PROLOGUE: [u8; 21] = [0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
    0x48, 0x8d, 0xac, 0x24, 0xf8, 0xfc, 0xff, 0xff];

/// Bytes the decrypted code must have (taken from a memory snapshot of build 1.23.10.13515).
/// file_exists+0x15: sub rsp,0x408; mov [rbp-0x78],-2; mov rax,[rip+..]; xor rax,rsp; mov [rbp+0x2f0],rax
/// open_file+0x14:   sub rsp,0x220; ...  is_absolute_path (0x5ff9c0) start
const SIGNATURES: &[(usize, &[u8])] = &[
    (0x1684e0, &PROLOGUE),
    (0x1684f5, &[0x48, 0x81, 0xec, 0x08, 0x04, 0x00, 0x00, 0x48, 0xc7, 0x45, 0x88, 0xfe, 0xff, 0xff, 0xff, 0x48,
        0x8b, 0x05, 0xad, 0x0c, 0xca, 0x00, 0x48, 0x33, 0xc4, 0x48, 0x89, 0x85, 0xf0, 0x02, 0x00, 0x00]),
    (0x16a404, &[0x48, 0x81, 0xec, 0x20, 0x02, 0x00, 0x00, 0x48, 0xc7, 0x44, 0x24, 0x50, 0xfe, 0xff, 0xff, 0xff,
        0x48, 0x89, 0x9c, 0x24, 0x78, 0x02, 0x00, 0x00, 0x48, 0x8b, 0x05, 0x95, 0xed, 0xc9, 0x00, 0x48]),
    (0x5ff9c0, &[0x48, 0x89, 0x5c, 0x24, 0x10, 0x56, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xf1, 0x48, 0xc7, 0xc3,
        0xff, 0xff, 0xff, 0xff, 0x48, 0xff, 0xc3, 0x80]),
];

/// The locale folder the mod keeps its localized files in (the mod is made for an English game).
const MOD_LOCALE_PREFIX: &str = "locales/enus/assets/";

static LOG: Mutex<Option<File>> = Mutex::new(None);
static INDEX: OnceLock<HashMap<String, String>> = OnceLock::new();
static SEEN: Mutex<Option<HashMap<String, bool>>> = Mutex::new(None);
static ORIG: OnceLock<usize> = OnceLock::new();

macro_rules! log {
    ($($t:tt)*) => {{
        if let Ok(mut l) = LOG.lock() {
            if let Some(f) = l.as_mut() {
                let _ = writeln!(f, $($t)*);
                let _ = f.flush();
            }
        }
    }};
}

#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_inst: HINSTANCE, reason: u32, _reserved: *mut c_void) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        // Only start a thread here (loader lock); everything else happens in it.
        std::thread::spawn(|| {
            // a panic in here must never take the game down: log it, leave the game unmodified
            if std::panic::catch_unwind(init).is_err() {
                log!("init failed (panic above); the game runs unmodified");
            }
        });
    }
    TRUE
}

fn init() {
    let log_path = std::env::var("SCR_LOADER_LOG").unwrap_or_else(|_| "scr_loader.log".into());
    if let Ok(f) = OpenOptions::new().create(true).write(true).truncate(true).open(&log_path) {
        *LOG.lock().unwrap() = Some(f);
    }
    log!("scr_loader {} started", env!("CARGO_PKG_VERSION"));
    std::panic::set_hook(Box::new(|info| {
        log!("PANIC: {}", info);
        log!("{}", std::backtrace::Backtrace::force_capture());
    }));

    let dirs: Vec<PathBuf> = std::env::var("SCR_LOADER_DIRS").unwrap_or_default()
        .split(';').filter(|s| !s.is_empty()).map(PathBuf::from).collect();
    let mut index = HashMap::new();
    for dir in &dirs {
        let before = index.len();
        add_dir(&mut index, dir, dir);
        log!("mod folder {}: {} files", dir.display(), index.len() - before);
    }
    let _ = INDEX.set(index);
    *SEEN.lock().unwrap() = Some(HashMap::new());

    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
    log!("StarCraft.exe base {:#x}", base);
    let start = Instant::now();
    loop {
        if SIGNATURES.iter().all(|&(rva, bytes)| matches(base + rva, bytes)) {
            break;
        }
        if start.elapsed() > Duration::from_secs(120) {
            log!("ERROR: code never matched the expected bytes: unsupported StarCraft version or the code \
                  is still encrypted. No hooks installed, the game runs unmodified.");
            for &(rva, bytes) in SIGNATURES {
                log!("  rva {:#x}: {}", rva, if matches(base + rva, bytes) { "ok" } else { "DIFFERENT" });
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    log!("code decrypted after {} ms, version check ok", start.elapsed().as_millis());
    let mut head = [0u8; 32];
    unsafe {
        let mut read = 0usize;
        ReadProcessMemory(GetCurrentProcess(), (base + (FILE_EXISTS - EXE_BASE)) as *const c_void,
            head.as_mut_ptr() as *mut c_void, head.len(), &mut read);
    }
    log!("file_exists first bytes: {}", head.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" "));

    let func = base + (FILE_EXISTS - EXE_BASE);
    match unsafe { install_hook(func) } {
        Ok(()) => log!("file_exists ({:#x}) hooked", func),
        Err(e) => log!("ERROR: hook not installed: {}; the game runs unmodified", e),
    }
}

/// `jmp qword ptr [rip+0]` followed by the 8-byte target
fn abs_jmp(target: usize) -> [u8; 14] {
    let mut j = [0xff, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    j[6..].copy_from_slice(&(target as u64).to_le_bytes());
    j
}

unsafe fn install_hook(func: usize) -> Result<(), String> {
    let tramp = VirtualAlloc(std::ptr::null(), 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) as *mut u8;
    if tramp.is_null() {
        return Err(format!("VirtualAlloc failed: {}", std::io::Error::last_os_error()));
    }
    std::ptr::copy_nonoverlapping(PROLOGUE.as_ptr(), tramp, PROLOGUE.len());
    let back = abs_jmp(func + PROLOGUE.len());
    std::ptr::copy_nonoverlapping(back.as_ptr(), tramp.add(PROLOGUE.len()), back.len());
    let _ = ORIG.set(tramp as usize);

    let mut patch = [0xccu8; 21];                         // jmp to the hook, rest int3 (never executed)
    patch[..14].copy_from_slice(&abs_jmp(file_exists_hook as *const () as usize));
    write_code(func, &patch)?;
    FlushInstructionCache(GetCurrentProcess(), func as *const c_void, patch.len());
    Ok(())
}

/// Writes code bytes: VirtualProtect only the patched bytes; fall back to WriteProcessMemory on ourselves.
unsafe fn write_code(addr: usize, bytes: &[u8]) -> Result<(), String> {
    let mut old = 0u32;
    if VirtualProtect(addr as *const c_void, bytes.len(), PAGE_EXECUTE_READWRITE, &mut old) != 0 {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
        let mut tmp = 0u32;
        VirtualProtect(addr as *const c_void, bytes.len(), old, &mut tmp);
        return Ok(());
    }
    let e1 = std::io::Error::last_os_error();
    let mut written = 0usize;
    if WriteProcessMemory(GetCurrentProcess(), addr as *const c_void, bytes.as_ptr() as *const c_void,
        bytes.len(), &mut written) != 0 && written == bytes.len()
    {
        log!("VirtualProtect failed ({}), WriteProcessMemory worked", e1);
        return Ok(());
    }
    Err(format!("VirtualProtect: {}; WriteProcessMemory: {}", e1, std::io::Error::last_os_error()))
}

fn matches(addr: usize, bytes: &[u8]) -> bool {
    let mut buf = vec![0u8; bytes.len()];
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(GetCurrentProcess(), addr as *const c_void, buf.as_mut_ptr() as *mut c_void,
            buf.len(), &mut read)
    };
    ok != 0 && read == bytes.len() && buf == bytes
}

fn add_dir(index: &mut HashMap<String, String>, root: &Path, dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        log!("cannot read {}", dir.display());
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        // metadata() follows symlinks (the mod folder may be one)
        let Ok(meta) = std::fs::metadata(&p) else { continue };
        if meta.is_dir() {
            add_dir(index, root, &p);
        } else if let Ok(rel) = p.strip_prefix(root) {
            let key = rel.to_string_lossy().replace('\\', "/").to_lowercase();
            // earlier folders win (overlay before the mod)
            index.entry(key).or_insert_with(|| p.to_string_lossy().replace('/', "\\"));
        }
    }
}

/// Requested game path -> absolute path of a mod file, if the mod has one.
fn lookup(path: &[u8]) -> Option<&'static String> {
    let index = INDEX.get()?;
    let s = String::from_utf8_lossy(path).replace('\\', "/").to_lowercase();
    let b = s.as_bytes();
    if b.is_empty() || b[0] == b'/' || (b.len() > 1 && b[1] == b':') {
        return None;                                     // already absolute: a real disk file
    }
    let s = s.trim_start_matches("./");
    index.get(&format!("{}{}", MOD_LOCALE_PREFIX, s)).or_else(|| index.get(s))
}

fn note(path: &[u8], hit: Option<&String>) {
    // log every mod hit once, and the first 400 distinct misses (to see which paths the game asks for)
    let key = String::from_utf8_lossy(path).into_owned();
    if let Ok(mut seen) = SEEN.lock() {
        if let Some(seen) = seen.as_mut() {
            if seen.contains_key(&key) {
                return;
            }
            let misses = seen.values().filter(|h| !**h).count();
            if hit.is_none() && misses >= 400 {
                return;
            }
            seen.insert(key.clone(), hit.is_some());
        }
    }
    match hit {
        Some(abs) => log!("MOD   {} -> {}", key, abs),
        None => log!("game  {}", key),
    }
}

/// Called by the game instead of file_exists (Win64 calling convention). Must never panic.
unsafe extern "C" fn file_exists_hook(out: *mut u8, out_size: usize, path: *const u8, params: *const c_void) -> u8 {
    let orig: FileExistsFn = std::mem::transmute(*ORIG.get().unwrap_unchecked());
    {
        if !path.is_null() {
            let p = CStr::from_ptr(path as *const _).to_bytes();
            let hit = lookup(p);
            note(p, hit);
            if let Some(abs) = hit {
                let bytes = abs.as_bytes();
                if out.is_null() {
                    return 1;
                }
                if bytes.len() < out_size {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
                    *out.add(bytes.len()) = 0;
                    return 1;
                }
                log!("path too long for the game's buffer ({} >= {}): {}", bytes.len(), out_size, abs);
            }
        }
        orig(out, out_size, path, params)
    }
}
