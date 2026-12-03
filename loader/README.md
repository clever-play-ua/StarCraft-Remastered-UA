# Loading the UA mod into StarCraft: Remastered — findings (2026-12-03)

Everything we learned while trying to (1) put the translation into the game archives of the Battle.net install and
(2) replace samase with our own loader. Read this before trying again; it saves a day.

## 1. Conclusions in short

| Way | Result | Why |
|---|---|---|
| samase64.exe (`F:\Games\StarCraft\remastered_ua_launcher64.bat` = `samase64.exe "remastered_ua"`) | **Works** on 1.23.10.13515 (whole game in Ukrainian, offline) | Existing third-party tool, closed source, x64 build of 2026-02-10 in `002_TOOLS`. |
| samase.exe (x86, `remastered_ua_launcher.bat`) | Worked on 2026-09-01 (`samase.log`) | Same tool, 32-bit game. |
| Custom CASC build in the **offline copy** (`war3-campaign-localization/tools/casc_custom.py`) | **Works** (one UA phrase verified) | No Battle.net there; the game only checks blocks against their keys. Can carry the whole translation (see 6). |
| Custom CASC build in the **Battle.net install** | **Impossible** | Battle.net Agent checks the build config against its MD5 name at Battle.net start and at every Play and silently re-downloads it. Details: `war3-campaign-localization/docs/CASC_EDITING.md` section 4. |
| Own loader `scr_loader` (this folder) | **Stopped** | The game refuses any change to its code in memory (`VirtualProtect` -> ERROR_INVALID_PARAMETER, `WriteProcessMemory` -> ERROR_NOACCESS). It is the `ReleaseAntiCheat` build (path of its PDB in Blizzard error reports). We decided not to work around anti-tamper/anti-cheat protection. |

So today: play the translation with samase64, or put it into the offline copy's archives.

## 2. What samase is

* Author neivv (Markus Heikkinen), Rust. `samase.exe` / `samase64.exe` and the injected `samase.dll` are closed
  source (`github.com/neivv/samase` = 404).
* What the launcher does (strings/imports of samase64.exe): finds the install (registry
  `Software\Blizzard Entertainment\Starcraft\InstallPath` or `ProgramData\Battle.net\Agent\product.db`), starts
  `StarCraft.exe -launch` suspended (`CreateProcessW`, `SuspendThread`), injects its DLL (`VirtualAllocEx`,
  `WriteProcessMemory`, `LoadLibraryW`), resumes. Options seen: `--starcraft_exe`, `--allow_extra_dlls`,
  env `SAMASE_MORE_DLLS`, per-dll `Initialize` (plugin init list).
* Running `StarCraft.exe -launch` without Battle.net = the game starts offline ("Battle"/campaign work).
* Its open-source libraries (all public on github.com/neivv):

| Repo | What | License |
|---|---|---|
| `samase_scarf` | Finds game functions/globals in any SC:R build; `src/bin/dump.rs` prints all of them. `tests/compare/<build>-64.txt` = full results for each build | Apache-2.0 |
| `scarf` | x86/x64 code analyzer used by samase_scarf | Apache-2.0 |
| `whack` | Hooking library (pure Rust) | Apache-2.0/MIT |
| `samase_plugin` | Plugin API (has `hook_file_read`, `read_file`) | MIT |
| also `aise`, `aice`, `mtl` (plugins), `animosity` (graphics), `PyMS` | | |

* samase log format: `No custom file for SD|arr/mapdata.dat:409` = variant | requested path : locale id.
  It merges string tables: `Loading xml-json string table patch rez/gluall.json` + `Merging string table with
  default game data`.

## 3. The game binary (x64, 1.23.10.13515)

* `x86_64\StarCraft.exe` `.text` is **encrypted on disk** (entropy 8.0). The disk import table has only
  `USER32!MessageBoxW` and `ClientSdk.dll` ordinal 1; the real code appears in memory after start. ClientSdk.dll
  exports 5 functions by ordinal only.
* Static analysis therefore needs a snapshot of the running process: `tools/memdump.py <disk exe> <out exe>`
  (read-only `PROCESS_VM_READ`; copies .text/.rdata/.pdata/... from memory into a copy of the disk PE and sets
  ImageBase to the runtime base). Taken while the game ran under samase64.
* `samase_scarf` `dump` on that snapshot found 53 functions, **all identical to its test `12310g`** (copy:
  `tools/samase_scarf_12310g-64.txt`, addresses there use base 0x140000000). So our build = 12310g and that file
  has every address (open_file, file_exists, load_dat, run_dialog, ...).
* Build `dump`: `cargo build --manifest-path <samase_scarf>/Cargo.toml --bin dump --features binaries_64`
  (37 s), run `target/debug/dump.exe <exe>`. On the encrypted disk exe it finds almost nothing.
* Helpers: `tools/scdis.py <snapshot> <rva> [n] [start]` (capstone disassembly, string/import notes),
  `tools/xref.py <pe> <string>...` (rip-relative references to a string). Needs `pip install capstone pefile`.
  Do not name a script `dis.py` (shadows the stdlib module that capstone imports).

### How the game opens a file (RVAs for 1.23.10.13515)

```
open_file(out_file, path, params)                    0x16a3f0
  if CN locale (0x23d370) and params flag: retry with "CN/" + path
  file_exists(buf, 0x104, path, params)               0x1684e0  -> writes the resolved path into buf
  is_relative(buf) = (path_root_len(buf) == 0)        0x5ffaa0 -> 0x5ff9c0 ("X:", "X:\", "\\" prefixes)
    relative -> CASC file object (0x70 bytes, vtables 0xab40e8...)   or 0x20-byte object (0xab4190...)
    absolute -> slashes normalised (0x600ba0), 0x20-byte DISK file object (vtables 0xab4088..., HANDLE at +0x18)
                opened by 0x9e64d0 = CreateFileW(path, GENERIC_READ, share 7, OPEN_EXISTING)
  out_file+0x30 = "opened" flag
file_exists:
  absolute path -> exists on disk (0x3abca0) -> copy to buf, true
  relative      -> tries "locales/%s/%s" (language), "locales/enUS/%s", "Assets\" prefix, SD/HD variants
file_exists prologue: 40 55 53 56 57 41 54 41 55 41 56 41 57 48 8d ac 24 f8 fc ff ff (21 bytes)
```

So the game itself can read any file from disk if `file_exists` returns an absolute path — that was the whole
idea of `scr_loader`: one hook on file_exists, no own file object. samase hooks both open_file and file_exists
(its 14-byte `jmp [rip]` was visible at both in the snapshot).

CASC paths vs mod paths: the mod mirrors the REQUESTED path, not the CASC one. CASC has e.g.
`SD/campaign/.../scenario.chk`, `HD2/Smk/starintr.webm`, `SD/rez/ESTP01X.TXT`; the mod has
`locales/enUS/Assets/campaign/...`, `smk/starintr.webm`, `locales/enUS/Assets/rez/ESTP01X.TXT`.
Lookup rule used: `<mod>/locales/enUS/Assets/<requested>`, then `<mod>/<requested>` (case-insensitive).

## 4. String tables (`build_mod.py`)

* The game reads `locales/<lang>/Assets/rez/<name>.json`: a list of `{"id","Key","Value"}`. The `.xml` twins are
  not read. Values hold control codes as 6-char text `\u0004` (and `\n`, `\\`), expanded by the string engine.
* Blizzard's own xml twins use two conventions: RC3.xml double-escaped (`\\4`, `\\n`), network.xml/gluAll.xml raw
  (real CR LF, control bytes; not well-formed XML).
* The mod's json files (RC3, stat_txt, help_txt, tips_txt) are already in the game's format.
  Five tables exist in the mod ONLY as xml: gluAll, network, gametype, GLUHIST, tips; their escapes are mixed
  (`\4` and `\\4`, `\n` and `\\n`, `&amp;lt;`). samase converted and merged them at runtime.
* `python build_mod.py <install> <mod> <out>` does that ahead of time: for every mod table writes
  `<out>/locales/enUS/Assets/rez/<name>.json` = the game's table (from CASC, `--lang`, default enUS) with the mod's
  values; game order kept, extra mod keys appended. Last run: gametype 27, gluAll 1214, GLUHIST 77, help_txt 37,
  network 166, RC3 442 (+3 added), stat_txt 1004, tips 103 added (game tips.json is `[]`), tips_txt 102 replaced.
  Output exists in `F:\Games\StarCraft\remastered_ua_overlay`.
* `python build_mod.py <install> <mod> --selftest`: game RC3.xml -> json matches its RC3.json in 976/978 (the 2 are
  Blizzard's own placeholders `3333`, `7777777`); per mod table, strings whose control codes differ from the game.
* Problems in the mod itself found by the self-test (they show in game with samase too):
  * RC3: 26 strings without the hotkey marks the original has (netdlg-5, video-3, video-8, ...);
  * stat_txt: ~239 strings whose control codes differ (dropped `\u0003` colour marks in research buttons; literal
    `\\` in STR_DEBURROW / STR_PLAYBACK_HELP_*, i.e. a backslash shown instead of a colour code);
  * gluAll/network xml: `&amp;lt;` twice-encoded (`<Гравцю: %s>`, `Сигнал при APM <`), fixed by build_mod.

## 5. `scr_loader` attempt (kept for reference, does not work)

* `scr_loader/` (launcher, x64): `scr_loader.exe [--game <dir>] <dir>...`; starts `x86_64\StarCraft.exe -launch`
  suspended from the install dir, `LoadLibraryW(scr_loader.dll)` in a remote thread, resumes; passes
  `SCR_LOADER_DIRS` / `SCR_LOADER_LOG` in the environment. This part worked (game starts offline, DLL loaded).
* `scr_loader_dll/`: waits until the code matches the expected bytes (it was already decrypted when the DLL ran,
  0 ms), indexes the mod folders, hooks file_exists. Panics are caught and logged; the game then runs unmodified.
* Test runs (log `F:\Games\StarCraft\scr_loader.log`):
  1. whack + `panic = "abort"`: the game closed (0xc0000409 in scr_loader.dll, Windows Application log).
  2. whack: `Couldn't VirtualProtect memory <base>:da0000 from 20: 00000057` (whack protects the whole image).
  3. own 21-byte patch: `VirtualProtect: os error 87; WriteProcessMemory: os error 998`. The code pages cannot be
     changed. **Stopped here by decision**: getting past this means defeating the game's anti-tamper/anti-cheat
     protection, which we do not do.
* Build notes: Rust GNU toolchain only (no MSVC, no gcc): windows-sys 0.60+ needs `dlltool` -> pin 0.59
  (`cargo update -p windows-sys@0.61.2 --precise 0.59.0` if a dependency pulls it in). Run cargo with
  `--manifest-path`, not `cd ... &&`.

## 6. If we come back

* Full translation for the offline copy: `build_mod.py` overlay + mod files -> one `casc_custom.py build` with all
  `path=file` pairs. Needs the requested-path -> CASC-path mapping (section 3: SD/HD2/locales variants) for
  non-rez files (videos, wav, scenario.chk, ESTxx.TXT).
* Fix the mod issues listed in section 4 in the repo files (they affect samase too).
* If Blizzard patches the game: samase_scarf's `tests/compare/<new build>-64.txt` gives the new addresses; samase64
  may need an update from its author.
* Leftovers to clean: `F:\Games\StarCraft\scr_loader.*`, `remastered_ua_scr_loader.bat`; the Battle.net install
  still has `Data\data\data.010` + extra .idx records from the keep-build-key test (harmless; `casc_custom.py
  restore --backup F:/ЗАГРУЗКИ/starcraft_remastered_razor/ua_work/bnet/casc_custom_backup` with Battle.net closed).
