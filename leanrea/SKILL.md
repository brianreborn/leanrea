---
name: leanrea
description: Reverse engineer shipped software with plain local CLI tools, no MCP needed. Covers Electron/JS bundles, native Mach-O/ELF/PE, Go/Rust/.NET/Flutter/WASM binaries, APKs, SQLite, pcaps, firmware and websites on Linux, macOS, BSD and Windows. Use to explain how a feature works, extract versions/deps, compare builds, or rebuild a feature.
---

# leanrea: fast path

You already know these tools. This file only lists the fastest command for each target, and the traps. Name an abstract op from Shims; pick the binary for this OS. Do not hard-code a Linux or macOS tool on the other platforms.

## Rules
- Never mutate the target. Read-only probes (`file`, `nm`, `strings`, a disassembly redirected to a file) run on the original. **copy-tree** only before a step that writes into the tree. Notes go to `$TMPDIR/re/n-<name>`, not into the union dir. **remove-copied-tree** unmounts before it deletes, and never deletes the lower layer. Tracer fallbacks: strace (Linux), ktrace/kdump or truss (BSD), dtruss/truss (macOS), procmon (Windows).
- Route by `file -b T` and the magic bytes first. Run the cheapest inventory next. Only then decompile or read code.
- `rg` skips hidden and ignored files, and bundlers hide code (Electron: `.webpack/`, `.vite/`). Always search extracted trees with `rg -uu`.
- Never `cat` a big or minified file. Slice it: `rg -o '.{0,200}NEEDLE.{0,200}' F | head`. Dump a disassembly once to a file, then grep that file.
- Batch independent probes into ONE shell call with `;` and `echo '--- name'` markers (quoted: zsh expands a bare `==x`). Cap every output with `head` or `-m`.
- Answer from evidence. In the answer, mark each claim as **seen** (cite file:offset, or a symbol/string) or **inferred**. A fact you did not find is **unknown**, not "absent". Static reading is not observed execution.
- A missing tool is not a blocker. Use the fallback in the same shim row, or the OS package manager (`brew`, `apt`/`dnf`, `pkg`, `winget`) if the user allows it.
- Turns cost more than bytes. Aim for 2–4 tool calls: one batched recon call, one or two targeted slices, then answer. Stop when every item you were asked has evidence. Do not re-verify what you already saw.

## Shims
One op, one row. The rest of this skill says the op, not the binary. Dynamic ops go light→heavy in the order written. Never open with Frida, lldb, gdb or windbg if a tracer can answer.

| Op | Linux | macOS | BSD | Windows |
|---|---|---|---|---|
| disassemble | `objdump -d -M intel` or `llvm-objdump -d --no-show-raw-insn -C` | `otool -tV` (literals and stubs inline) or `llvm-objdump -d` | `llvm-objdump -d` (base LLVM) | `dumpbin /DISASM`; else windbg `uf`, or `llvm-objdump -d` |
| list-exports | `nm -D --defined-only` | `nm -gU`; `xcrun dyld_info -exports` | `nm -D --defined-only` or `llvm-nm --dynamic` | `dumpbin /EXPORTS` |
| list-imports | `nm -D --undefined-only`; `readelf -dW` (NEEDED) | `nm -u`; `xcrun dyld_info -imports` | `nm -D`; `llvm-readelf -dW` | `dumpbin /IMPORTS /DEPENDENTS`; Dependencies.exe for the delay-load graph |
| attach-tracer | `strace -f` → `ltrace` → gdb | `fs_usage` / `log stream` → `dtruss` or `truss` → `dtrace` → `lldb` | `ktrace -p` + `kdump`, or `truss -f` → `lldb` | procmon → windbg |

In containers, CI, SIP/AMFI and jails, ptrace, dtrace and ktrace are often EPERM. That denial is **unknown**, not "no behavior". Stay on the static rows.

## copy-tree / remove-copied-tree
A writable tree whose source stays immutable. `D=$TMPDIR/re/<name>`, with `SRC` and every mount path absolute. Reuse `D` if that mount or clone already exists, and remember which row you used. Prefer a CoW union mount. upperdir and the overlay workdir must be empty and on the same filesystem. If the mount returns EPERM or ENOTSUP, fall through. Do not write `SRC` instead.

| Union | copy-tree | remove-copied-tree |
|---|---|---|
| Linux overlayfs | `mkdir -p $D/u $D/w $D/m && mount -t overlay overlay -o lowerdir=SRC,upperdir=$D/u,workdir=$D/w,metacopy=on $D/m`. Drop `metacopy=on` if the kernel rejects it. Add `redirect_dir=on` if renaming a lower directory returns EXDEV. Work in `$D/m`. | `umount $D/m && rm -rf $D` |
| fuse-overlayfs (no root) | `mkdir -p $D/u $D/w $D/m && fuse-overlayfs -o lowerdir=SRC,upperdir=$D/u,workdir=$D/w $D/m` | `fusermount3 -u $D/m \|\| fusermount -u $D/m \|\| umount $D/m`; then `rm -rf $D` |
| unionfs-fuse | `mkdir -p $D/u $D/m && unionfs-fuse -o cow $D/u=RW:SRC=RO $D/m` (some packages name the binary `unionfs`) | `fusermount3 -u $D/m \|\| fusermount -u $D/m`; then `rm -rf $D` |
| aufs | `mkdir -p $D/u $D/m && mount -t aufs -o br:$D/u=rw:SRC=ro none $D/m` | `umount $D/m && rm -rf $D` |
| FreeBSD unionfs | `mkdir -p $D/u && mount -t unionfs -o below,noatime,copymode=transparent SRC $D/u`. Work in `$D/u` (upper layer and mount point). A write copies the lower file up. | `umount $D/u && rm -rf $D` |
| DragonFly union | `mkdir -p $D/u && mount_union -b SRC $D/u` (4.4BSD `-b`, not FreeBSD `copymode`). If `mount_union` is absent, fall through. Work in `$D/u`. | `umount $D/u && rm -rf $D` |
| NetBSD union | `mkdir -p $D/u && mount_union -b SRC $D/u` (same as `mount -t union -o -b SRC $D/u`). Work in `$D/u`. | `umount $D/u && rm -rf $D` |

No union mount on current macOS, OpenBSD, illumos, or Windows (WCIFS is container-only; do not invent a `mount`). Fall through in this order:

| Clone | copy-tree | remove-copied-tree |
|---|---|---|
| macOS APFS | `mkdir -p $D && cp -cR SRC $D/tree`. `cp -c` alone is not a tree copy. If clonefile fails (not APFS, or cross-volume), `cp -R` or `ditto SRC $D/tree`. | `rm -rf $D` |
| btrfs subvolume | `btrfs subvolume snapshot SRC $D/tree` only when `SRC` itself is a subvolume, not a subdirectory of one | `btrfs subvolume delete $D/tree` |
| reflink (btrfs, XFS, OpenZFS block cloning) | GNU: `cp -a --reflink=auto SRC $D/tree`. FreeBSD `cp -R` uses `copy_file_range` when `vfs.zfs.bclone_enabled=1`. | `rm -rf $D` |
| ZFS dataset (FreeBSD, Linux, illumos) | `zfs snapshot DS@re-NAME && zfs clone DS@re-NAME DS/re-NAME` only when `SRC` is that dataset's mountpoint | `zfs destroy DS/re-NAME && zfs destroy DS@re-NAME` |
| Windows ReFS | `Copy-Item -LiteralPath SRC -Destination $D\tree -Recurse` block-clones on the same ReFS volume. NTFS is a full copy. | `Remove-Item -Recurse -Force $D` |
| else | `cp -a SRC $D/tree`, or `robocopy SRC $D\tree /E` | delete only `$D` |

`rm -rf` on a live union mount whiteouts or copy-up into the source. Unmount first. Never pass the lower layer, `SRC`, to remove-copied-tree. A directory you created (`asar` extract, `jadx -d`) is not a union; deleting it is fine. One file (a sqlite db) uses the reflink or APFS row, plus its `-wal`, not a union mount.

## First move: one call each, paste and run
Native (Mach-O):
```sh
T=./bin; D=$TMPDIR/re/n-$(basename $T); mkdir -p $D; file $T; lipo -info $T; otool -L $T; echo '--- EXPORTS'; nm -gU $T | head -150; echo '--- IMPORTS'; nm -u $T | rg -v '^__Z|napi_' | tr '\n' ' '; echo; echo '--- STRINGS'; strings -a -n 6 $T | rg -v '^[_$.]' | head -400; otool -tV $T > $D/dis.txt; echo '--- FUNCS'; rg '^[_a-zA-Z].*:$' $D/dis.txt | rg -v '^_?_?Z?N?St3' | head -150
```
Then read one function: `awk '/^FUNC_LABEL:$/{p=1;next} p&&/^[_a-zA-Z].*:$/{exit} p' $D/dis.txt | rg 'bl|b\.|cmp|literal|mov\s+w2'`.

ELF (Linux or BSD) — same idea, shim binaries (`llvm-readelf` / `llvm-nm` if base `readelf`/`nm -D` is missing):
```sh
T=./bin; D=$TMPDIR/re/n-$(basename $T); mkdir -p $D; file $T; readelf -dW $T | rg NEEDED; echo '--- EXPORTS'; nm -D --defined-only $T | head -150; echo '--- IMPORTS'; nm -D --undefined-only $T | head -80; echo '--- STRINGS'; strings -a -n 6 $T | head -400; objdump -d -M intel $T > $D/dis.txt
```

PE (Windows): `dumpbin /HEADERS /EXPORTS /IMPORTS /DEPENDENTS T`, then `dumpbin /DISASM T > %TEMP%\re\dis.txt`. No VS tools: `llvm-objdump -p -d T`.

Electron:
```sh
A=./app.asar; X=$TMPDIR/re/asar; rm -rf $X; npx -y @electron/asar extract $A $X && jq '{name,version,main}' $X/package.json; find $X -path '*/node_modules' -prune -o -type f \( -name '*.js' -o -name '*.node' \) -print | head -60; ls ${A}.unpacked/node_modules 2>/dev/null; rg -uu -l --glob '!node_modules' 'exposeInMainWorld' $X
```
Then slice the needle across the bundle: `rg -uu -o --glob '!node_modules' '.{0,250}NEEDLE.{0,250}' $X | head -20`.

Go: `go version -m T` alone usually answers the question.

Runtime tracer (attach first, lightest in the attach-tracer row). Notes dir, not the union dir. Then `rg` the log for open/connect/exec:
```sh
D=${D:-$TMPDIR/re/n-trace}; mkdir -p "$D"
# Linux
strace -f -e file,network,process -o $D/trace.txt -p PID
# macOS
dtruss -p PID
# or: truss -f -p PID
# BSD
ktrace -p PID; kdump
# or: truss -f -p PID
```
Windows: procmon, filter to that PID, save CSV, then `rg`. If the attach is EPERM, stop. Do not escalate to a debugger just to dodge the sandbox.

## Router
| Target (detect) | Fastest path |
|---|---|
| Electron app (`*.app/Contents/Resources/app.asar`) | `npx -y @electron/asar extract app.asar X` (also see `app.asar.unpacked/` for `.node` addons). Entry point: `jq .main X/package.json`. Surface: `rg -n -o '.{0,120}(ipcMain\.(handle\|handleOnce\|on\|once)\|ipcRenderer\.(invoke\|send\|sendSync\|on)\|contextBridge\.exposeIn(Main\|Isolated)World\|webPreferences\|preload:\|nodeIntegration\|contextIsolation\|sandbox\|\.node\b).{0,160}' -uu X --glob '!node_modules'`. App-specific IPC wrappers often hide the channels, so also run `rg -uu -o '"[a-z]+:[a-z0-9:-]+"' X/<main> \| sort -u`. Fuses: `npx -y @electron/fuses read --app A.app`. |
| Web bundle / minified JS | Find `sourceMappingURL`. If the map has `sourcesContent`, dump the sources: `jq -r '.sources[]'`. For webpack, grep the module ids, then slice around the hit. For pretty-print: `npx -y prettier --parser babel F > F.pretty.js`, then read with line ranges. |
| Hermes / bytenode / V8 snapshot | Hermes magic is `c6 1f bc 03` (`index.android.bundle`): use `hermes-dec` / `hbc-decompiler`. `.jsc` (bytenode) cannot be decompiled: use strings and runtime hooks. |
| Mach-O (`file`: Mach-O) | `lipo -info` (thin first: `lipo -thin arm64 -o T1 T`). Then: `otool -L` (libs); list-exports / list-imports; `strings -a -n 6`; `otool -l \| rg -A3 'LC_(RPATH\|BUILD_VERSION)'`; `codesign -d --entitlements :- T`; `otool -ov` (ObjC classes/methods); `xcrun swift-demangle --compact`. |
| Native code logic | disassemble (Shims) into `$D/dis.txt`. Find the function: `rg -n '^_?.*Name.*:$'`. Read the call/string trail: `awk '/^FUNC:/{p=1} p&&/^[_a-zA-Z].*:$/&&!/FUNC/{exit} p' dis.txt \| rg 'bl\|call\|literal\|cmp'`. macOS `otool -tV` labels literals and stubs inline, which is often enough. Linux, BSD and Windows: grep the same way on `objdump` / `llvm-objdump` / `dumpbin /DISASM`. Only for real pseudocode: Ghidra `analyzeHeadless $D p -import T -postScript DecompileAll.java -deleteProject` or `r2 -qc 'aaa; pdc @ sym.X' T`. |
| ELF (Linux/BSD) | `readelf -hlSW` (`llvm-readelf` on a BSD base system), list-imports (NEEDED), list-exports, disassemble. checksec: `pwn checksec` or `checksec --file`. |
| PE (Windows) | `dumpbin /HEADERS /EXPORTS /IMPORTS /DEPENDENTS`. Dependencies.exe when you need the delay-load / forwarding graph, not just the import names. disassemble with `dumpbin /DISASM` or windbg `u` / `uf`. Resources: `wrestool` or `pefile`. No dumpbin: `llvm-objdump -x -d` or `objdump -x`. |
| Go (`__go_buildinfo`, `.go.buildinfo`) | `go version -m T` gives the toolchain, path, mod, deps and build flags in one call. Without Go: `strings -a T \| rg -m1 -A200 'Go buildinf' `. Symbols survive stripping: `go tool nm T \| rg main\.`. |
| Rust | Deps (cargo-auditable): `cargo audit bin T`, or extract `.dep-v0` / `__DATA,.dep-v0` and zlib-inflate it. Compiler: `strings -a T \| rg -o '/rustc/[0-9a-f]{40}' \| sort -u`. Crates from paths: `strings -a T \| rg -o '[a-z0-9_-]+-[0-9]+\.[0-9]+\.[0-9]+/src' \| sort -u`. |
| .NET (`file`: Mono/.Net) | `ilspycmd -p -o X T.dll` (install: `dotnet tool install -g ilspycmd`), then `rg`. P/Invoke: `rg DllImport X`. NativeAOT/IL2CPP are native: use the native rows. |
| Android APK | `jadx -d X --show-bad-code a.apk` then `rg`. Resources/manifest only: `apktool d --no-src -o X a.apk`. Quick look: `unzip -l a.apk`. `lib/*/libflutter.so` means Flutter (Dart AOT: `blutter`); `libhermes.so` means React Native (Hermes row). |
| Flutter snapshot hash | In `libapp.so`, find magic `f5 f5 dc dc`; the 32 hex chars at +20 are the snapshot hash. Map it to a Dart version. |
| WASM | `wasm-objdump -x`, `wasm2wat`, `wasm-decompile` (WABT). |
| SQLite | copy-tree the db file (reflink row, not a union) and the `-wal` beside it. `sqlite3 'file:C?mode=ro' '.schema'`, then `SELECT * FROM t LIMIT 20`. |
| plist / nib / car | `plutil -p F`. Info.plist holds the bundle id, URL schemes and privacy strings. Asset catalogs: `assetutil --info Assets.car`. |
| pcap / HAR | `tshark -r C -q -z conv,tcp`; `tshark -r C -T fields -e dns.qry.name -e tls.handshake.extensions_server_name -e http.request.full_uri \| sort -u`. HAR: `jq -r '.log.entries[].request \| .method+" "+.url'`. |
| Firmware | `binwalk -e F` or `unblob -e X F`. Then route each extracted binary through this table. |
| Website | `curl -sL URL` for the HTML and script srcs, then fetch the JS and slice it. For runtime behavior, use a headless browser with a network log (Playwright `page.on('request')`) or Chrome `--remote-debugging-port`. |
| Running app / runtime | Light→heavy, attach-tracer shim. Linux: `strace -f -p PID` or `ltrace`. macOS: `fs_usage` / `log stream --predicate 'process=="X"'`, then `dtruss`/`truss`/`dtrace`, then `lldb -p PID`. BSD: `ktrace -p PID` + `kdump` or `truss -f -p PID`, then `lldb`. Windows: procmon, then windbg `-p PID`. Android: `adb logcat`, then `frida -U -f pkg -l hook.js`. Electron main: `--inspect` only if the RunAsNode/inspect fuses allow it. |

## Speed patterns
- Strings and imports first. On a small binary, list-imports + `strings` + list-exports usually answer "what does it do" with no disassembly.
- To find who uses a string: get its address from the disassembly ("literal pool for" on `otool -tV`, or the `.rodata` xref on Linux/BSD), then the enclosing function label above that line.
- A C++ name in a `bl`/`call` target already tells you the protocol (for example `getpeereid`, `write`, `std::hash`). Read the call sequence, not every instruction.
- For JS, go from the native/JS boundary inward: find the native call, then its caller class, then the IPC registration, then the renderer/preload.
- Comparing versions: diff the inventories (list-exports, the module list, `go version -m`) before you diff any code.
- Dynamic work is light→heavy: tracer log, then a debugger, then Frida. A blocked tracer is not a reason to skip ahead.
- Rebuilding: write the minimal reimplementation, then test it against the original (same inputs, same outputs).

## Install (only on request)
macOS: `brew install jadx apktool radare2 binwalk wabt wireshark ghidra`.
Linux: `apt`/`dnf` install `binutils strace ltrace radare2 jadx apktool binwalk wireshark-common`.
BSD: base already has `llvm-objdump`, `ktrace`/`kdump`, and `truss` (FreeBSD). `pkg install` binutils, radare2, jadx, binwalk as needed.
Windows: Visual Studio `dumpbin`, WinDbg, [Dependencies](https://github.com/lucasg/Dependencies), Sysinternals procmon.
Any OS: `npm i -g @electron/asar` · `dotnet tool install -g ilspycmd` · `cargo install cargo-audit`.
