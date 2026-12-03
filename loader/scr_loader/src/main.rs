//! scr_loader.exe — starts StarCraft: Remastered x64 with scr_loader.dll injected (what samase64.exe does).
//!
//!   scr_loader.exe [--game <install dir>] <mod dir> [<mod dir> ...]
//!
//! Mod dirs are searched in the given order (put the generated overlay first). Relative dirs are taken from the
//! install dir. The game is started as `x86_64\StarCraft.exe -launch` without Battle.net (offline), suspended;
//! the DLL is loaded with LoadLibraryW in a remote thread, then the game continues.
//! The DLL finds its settings in environment variables: SCR_LOADER_DIRS (';'-separated), SCR_LOADER_LOG.

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, WAIT_OBJECT_0};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{VirtualAllocEx, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, GetExitCodeThread, ResumeThread, TerminateProcess, WaitForSingleObject,
    CREATE_SUSPENDED, PROCESS_INFORMATION, STARTUPINFOW,
};

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn fail(msg: String) -> ! {
    eprintln!("scr_loader: {}", msg);
    std::process::exit(1);
}

fn main() {
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let mut args = std::env::args_os().skip(1);
    let mut game: Option<PathBuf> = None;
    let mut dirs: Vec<PathBuf> = Vec::new();
    while let Some(a) = args.next() {
        if a == "--game" {
            game = args.next().map(PathBuf::from);
        } else {
            dirs.push(PathBuf::from(a));
        }
    }
    let is_install = |p: &Path| p.join("x86_64").join("StarCraft.exe").is_file();
    let game = game
        .or_else(|| std::env::current_dir().ok().filter(|d| is_install(d)))
        .or_else(|| Some(exe_dir.clone()).filter(|d| is_install(d)))
        .unwrap_or_else(|| fail("StarCraft install not found: run from the install folder or pass --game <dir>".into()));
    let game = std::fs::canonicalize(&game).unwrap_or(game);
    let game = PathBuf::from(game.to_string_lossy().trim_start_matches(r"\\?\"));
    if dirs.is_empty() {
        fail("usage: scr_loader.exe [--game <install dir>] <mod dir> [<mod dir> ...]".into());
    }
    let dirs: Vec<String> = dirs.iter().map(|d| {
        let d = if d.is_absolute() { d.clone() } else { game.join(d) };
        if !d.is_dir() {
            fail(format!("mod folder not found: {}", d.display()));
        }
        d.to_string_lossy().into_owned()
    }).collect();
    let dll = exe_dir.join("scr_loader.dll");
    if !dll.is_file() {
        fail(format!("{} not found", dll.display()));
    }
    let sc = game.join("x86_64").join("StarCraft.exe");
    let log = game.join("scr_loader.log");
    std::env::set_var("SCR_LOADER_DIRS", dirs.join(";"));
    std::env::set_var("SCR_LOADER_LOG", &log);
    println!("game:  {}", sc.display());
    for d in &dirs {
        println!("mod:   {}", d);
    }
    println!("log:   {}", log.display());

    unsafe {
        let app = wide(&sc);
        let mut cmd = wide(format!("\"{}\" -launch", sc.display()));
        let cwd = wide(&game);
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        if CreateProcessW(app.as_ptr(), cmd.as_mut_ptr(), null(), null(), 0, CREATE_SUSPENDED, null(),
            cwd.as_ptr(), &si, &mut pi) == 0
        {
            fail(format!("CreateProcessW failed: {}", GetLastError()));
        }
        let kill = |msg: String| -> ! {
            TerminateProcess(pi.hProcess, 1);
            fail(msg)
        };

        // LoadLibraryW(dll) in the game process. kernel32 is at the same address in every process of a session.
        let path = wide(&dll);
        let bytes = path.len() * 2;
        let mem = VirtualAllocEx(pi.hProcess, null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if mem.is_null() {
            kill(format!("VirtualAllocEx failed: {}", GetLastError()));
        }
        if WriteProcessMemory(pi.hProcess, mem, path.as_ptr() as *const c_void, bytes, null_mut()) == 0 {
            kill(format!("WriteProcessMemory failed: {}", GetLastError()));
        }
        let k32 = GetModuleHandleW(wide("kernel32.dll").as_ptr());
        let load_library = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr())
            .unwrap_or_else(|| kill("LoadLibraryW not found".into()));
        let thread = CreateRemoteThread(pi.hProcess, null(), 0, Some(std::mem::transmute(load_library)), mem, 0,
            null_mut());
        if thread.is_null() {
            kill(format!("CreateRemoteThread failed: {}", GetLastError()));
        }
        if WaitForSingleObject(thread, 60_000) != WAIT_OBJECT_0 {
            kill("LoadLibraryW in the game did not finish in 60 s".into());
        }
        let mut code = 0u32;
        GetExitCodeThread(thread, &mut code);
        CloseHandle(thread);
        if code == 0 {
            kill("LoadLibraryW of scr_loader.dll failed in the game process".into());
        }
        ResumeThread(pi.hThread);
        println!("started, pid {}", pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}
