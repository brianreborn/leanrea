---
name: leanrea
description: Reverse engineer shipped software with plain local CLI tools, no MCP. Electron/JS, Mach-O/ELF/PE, Go/Rust/.NET/Flutter/WASM, APKs, SQLite, pcaps, firmware, websites. Use to explain a feature, extract versions or deps, compare builds, or rebuild one.
---

# leanrea: fast path

Fastest command and the traps. Say the op. The shim picks the binary.

## Rules
- Never write the target. Read-only probes (`file`, `nm`, `strings`, disassembly redirected to a file) use the original. **copy-tree** only before a step that writes into the tree. Notes go to `$TMPDIR/re/n-<name>`, not the union dir.
- Route by `file -b T` and the magic bytes, then the cheapest inventory, then decompile.
- `rg` skips hidden and ignored files. Bundlers hide code (`.webpack/`, `.vite/`). Search extracts with `rg -uu`.
- Never `cat` a big or minified file. Slice: `rg -o '.{0,200}NEEDLE.{0,200}' F | head`. Dump disassembly once, then grep that file.
- Batch probes into one shell call (`;`, `echo '--- name'`; quote `==`, zsh expands it). Cap with `head` or `-m`.
- Mark each claim **seen** (file:offset, symbol, or string), **inferred**, or **unknown**. Not found is not "absent". Static reading is not observed execution.
- A missing tool is not a blocker: next cell in the row, or `brew` / `apt`/`dnf` / `pkg` / `winget` if the user allows it.
- Turns cost more than bytes. One batched recon, one or two slices, then answer. Do not re-verify what you already saw.

## Shims
Light→heavy, left to right. Do not open Frida, lldb, gdb, or windbg if a tracer can answer. Tracer EPERM (container, CI, SIP/AMFI, jail) is **unknown**, not "no behavior".

| Op | Linux | macOS | BSD | Windows |
|---|---|---|---|---|
| disassemble | `objdump -d -M intel` or `llvm-objdump -d --no-show-raw-insn -C` | `otool -tV` or `llvm-objdump -d` | `llvm-objdump -d` | `dumpbin /DISASM`, else windbg `uf` |
| list-exports | `nm -D --defined-only` | `nm -gU`; `xcrun dyld_info -exports` | `nm -D --defined-only` or `llvm-nm --dynamic` | `dumpbin /EXPORTS` |
| list-imports | `nm -D --undefined-only`; `readelf -dW` | `nm -u`; `xcrun dyld_info -imports` | `nm -D`; `llvm-readelf -dW` | `dumpbin /IMPORTS /DEPENDENTS`; Dependencies.exe for delay-load |
| attach-tracer | `strace -f -e file,network,process -o $D/trace.txt -p PID` → `ltrace` → gdb | `fs_usage` / `log stream` → `dtruss` or `truss -f -p PID` → `dtrace` → `lldb` | `ktrace -p PID` + `kdump`, or `truss -f -p PID` → `lldb` | procmon → windbg |

## copy-tree / remove-copied-tree
Writable tree, SRC immutable. `D=$TMPDIR/re/<name>`, absolute paths, reuse if mounted. `u` and overlay `w` start empty on one filesystem. EPERM or ENOTSUP: next row; do not write SRC. Unmount, then `rm -rf $D`. `rm` on a live union whiteouts or copy-up into SRC. asar/jadx output is a plain directory. One file (sqlite + `-wal`): reflink or APFS, not a union.

| Union | mount |
|---|---|
| overlayfs | `mkdir -p $D/u $D/w $D/m && mount -t overlay overlay -o lowerdir=SRC,upperdir=$D/u,workdir=$D/w,metacopy=on $D/m`. Drop metacopy if rejected. Add `redirect_dir=on` if a lower rename returns EXDEV. Work `$D/m`; `umount $D/m`. |
| fuse-overlayfs | Same dirs. `fuse-overlayfs -o lowerdir=SRC,upperdir=$D/u,workdir=$D/w $D/m`. Off: `fusermount3 -u $D/m \|\| fusermount -u $D/m \|\| umount $D/m`. |
| unionfs-fuse | `mkdir -p $D/u $D/m && unionfs-fuse -o cow $D/u=RW:SRC=RO $D/m` (binary may be `unionfs`). Off: same fusermount chain. |
| aufs | `mkdir -p $D/u $D/m && mount -t aufs -o br:$D/u=rw:SRC=ro none $D/m`; `umount $D/m`. |
| FreeBSD | `mkdir -p $D/u && mount -t unionfs -o below,noatime,copymode=transparent SRC $D/u`. Work `$D/u`; `umount $D/u`. |
| DragonFly, NetBSD | `mkdir -p $D/u && mount_union -b SRC $D/u`, else next row. Work `$D/u`; `umount $D/u`. |

No union mount on macOS, OpenBSD, illumos, or Windows.

| Clone | command |
|---|---|
| APFS | `mkdir -p $D && cp -cR SRC $D/tree`. Not bare `cp -c`. Else `cp -R` or `ditto`. |
| btrfs subvolume | `btrfs subvolume snapshot SRC $D/tree` only when SRC is the subvolume. Remove with `btrfs subvolume delete $D/tree`. |
| reflink | `cp -a --reflink=auto SRC $D/tree`. FreeBSD: `cp -R` when `vfs.zfs.bclone_enabled=1`. |
| ZFS dataset | `zfs snapshot DS@re-NAME && zfs clone DS@re-NAME DS/re-NAME` only when SRC is that mount. Remove: `zfs destroy` the clone, then the snapshot. |
| ReFS | `Copy-Item -LiteralPath SRC -Destination $D\tree -Recurse` (block-clones on the same volume; NTFS is a full copy). Remove: `Remove-Item -Recurse -Force $D`. |
| else | `cp -a SRC $D/tree`, or `robocopy SRC $D\tree /E`. |

## First move
Mach-O:
```sh
T=./bin; D=$TMPDIR/re/n-$(basename $T); mkdir -p $D; file $T; lipo -info $T; otool -L $T; echo '--- EXPORTS'; nm -gU $T | head -150; echo '--- IMPORTS'; nm -u $T | rg -v '^__Z|napi_' | tr '\n' ' '; echo; echo '--- STRINGS'; strings -a -n 6 $T | rg -v '^[_$.]' | head -400; otool -tV $T > $D/dis.txt; echo '--- FUNCS'; rg '^[_a-zA-Z].*:$' $D/dis.txt | rg -v '^_?_?Z?N?St3' | head -150
```
One function: `awk '/^FUNC_LABEL:$/{p=1;next} p&&/^[_a-zA-Z].*:$/{exit} p' $D/dis.txt | rg 'bl|b\.|cmp|literal|mov\s+w2'`.

ELF (Linux/BSD; `llvm-readelf` / `llvm-nm` if `readelf` or `nm -D` is missing):
```sh
T=./bin; D=$TMPDIR/re/n-$(basename $T); mkdir -p $D; file $T; readelf -dW $T | rg NEEDED; echo '--- EXPORTS'; nm -D --defined-only $T | head -150; echo '--- IMPORTS'; nm -D --undefined-only $T | head -80; echo '--- STRINGS'; strings -a -n 6 $T | head -400; objdump -d -M intel $T > $D/dis.txt
```

PE: `dumpbin /HEADERS /EXPORTS /IMPORTS /DEPENDENTS T`, then disassemble into `%TEMP%\re\n-dis.txt`. No VS tools: `llvm-objdump -p -d T`.

Electron:
```sh
A=./app.asar; X=$TMPDIR/re/asar; rm -rf $X; npx -y @electron/asar extract $A $X && jq '{name,version,main}' $X/package.json; find $X -path '*/node_modules' -prune -o -type f \( -name '*.js' -o -name '*.node' \) -print | head -60; ls ${A}.unpacked/node_modules 2>/dev/null; rg -uu -l --glob '!node_modules' 'exposeInMainWorld' $X
```
Slice: `rg -uu -o --glob '!node_modules' '.{0,250}NEEDLE.{0,250}' $X | head -20`.

Go: `go version -m T` is usually enough. Tracer: set `D=$TMPDIR/re/n-<name>` and run attach-tracer. `rg` the log for open/connect/exec. EPERM: stop.

## Router
| Target (detect) | Fastest path |
|---|---|
| Electron (`app.asar`) | `npx -y @electron/asar extract app.asar X` (also `app.asar.unpacked/` for `.node`). Entry: `jq .main X/package.json`. Surface: `rg -n -o '.{0,120}(ipcMain\.(handle\|handleOnce\|on\|once)\|ipcRenderer\.(invoke\|send\|sendSync\|on)\|contextBridge\.exposeIn(Main\|Isolated)World\|webPreferences\|preload:\|nodeIntegration\|contextIsolation\|sandbox\|\.node\b).{0,160}' -uu X --glob '!node_modules'`. Hidden channels: `rg -uu -o '"[a-z]+:[a-z0-9:-]+"' X/<main> \| sort -u`. Fuses: `npx -y @electron/fuses read --app A.app`. |
| Minified JS | `sourceMappingURL`; `jq -r '.sources[]'` if `sourcesContent`. Webpack: grep the module id, then slice. Pretty: `npx -y prettier --parser babel F > F.pretty.js`. |
| Hermes / bytenode | Hermes magic `c6 1f bc 03`: `hermes-dec` / `hbc-decompiler`. `.jsc` will not decompile: strings and hooks. |
| Mach-O | `lipo -info` (thin: `lipo -thin arm64 -o T1 T`). `otool -L`; list-exports; list-imports; `strings -a -n 6`; `otool -l \| rg -A3 'LC_(RPATH\|BUILD_VERSION)'`; `codesign -d --entitlements :- T`; `otool -ov`; `xcrun swift-demangle --compact`. |
| Native logic | disassemble to `$D/dis.txt`. `rg -n '^_?.*Name.*:$'`. Calls: `awk '/^FUNC:/{p=1} p&&/^[_a-zA-Z].*:$/&&!/FUNC/{exit} p' dis.txt \| rg 'bl\|call\|literal\|cmp'`. `otool -tV` labels literals and stubs. Pseudocode only: Ghidra `analyzeHeadless $D p -import T -postScript DecompileAll.java -deleteProject` or `r2 -qc 'aaa; pdc @ sym.X' T`. |
| ELF (Linux/BSD) | `readelf -hlSW` (`llvm-readelf` on BSD base), list-imports, list-exports, disassemble. `pwn checksec` or `checksec --file`. |
| PE | `dumpbin /HEADERS` plus list-exports, list-imports, disassemble. Resources: `wrestool` or `pefile`. No dumpbin: `llvm-objdump -x -d`. |
| Go | `go version -m T` (toolchain, path, mod, deps, flags). Else `strings -a T \| rg -m1 -A200 'Go buildinf'`. Symbols survive strip: `go tool nm T \| rg main\.`. |
| Rust | `cargo audit bin T`, or zlib-inflate `.dep-v0` / `__DATA,.dep-v0`. Compiler: `strings -a T \| rg -o '/rustc/[0-9a-f]{40}' \| sort -u`. Crates: `strings -a T \| rg -o '[a-z0-9_-]+-[0-9]+\.[0-9]+\.[0-9]+/src' \| sort -u`. |
| .NET | `ilspycmd -p -o X T.dll` (`dotnet tool install -g ilspycmd`), then `rg`. P/Invoke: `rg DllImport X`. NativeAOT/IL2CPP: native rows. |
| APK | `jadx -d X --show-bad-code a.apk`, then `rg`. Manifest only: `apktool d --no-src -o X a.apk`. `unzip -l`. `libflutter.so`: Flutter (`blutter`). `libhermes.so`: React Native. |
| Flutter hash | In `libapp.so`, magic `f5 f5 dc dc`; 32 hex chars at +20 are the snapshot hash. |
| WASM | `wasm-objdump -x`, `wasm2wat`, `wasm-decompile`. |
| SQLite | copy-tree the db and its `-wal` (reflink or APFS). `sqlite3 'file:C?mode=ro' '.schema'`; `SELECT * FROM t LIMIT 20`. |
| plist / nib / car | `plutil -p F` (bundle id, URL schemes, privacy strings). `assetutil --info Assets.car`. |
| pcap / HAR | `tshark -r C -q -z conv,tcp`; `tshark -r C -T fields -e dns.qry.name -e tls.handshake.extensions_server_name -e http.request.full_uri \| sort -u`. HAR: `jq -r '.log.entries[].request \| .method+" "+.url'`. |
| Firmware | `binwalk -e F` or `unblob -e X F`, then this table. |
| Website | `curl -sL URL`, then slice the scripts. Runtime: Playwright `page.on('request')` or Chrome `--remote-debugging-port`. |
| Running app | attach-tracer. Android: `adb logcat`, then `frida -U -f pkg -l hook.js`. Electron `--inspect` only if the RunAsNode/inspect fuses allow it. |

## Speed
- list-imports + `strings` + list-exports before any disassembly.
- A string's function is the label above its literal-pool or `.rodata` xref.
- A `bl`/`call` target's name is the protocol (`getpeereid`, `write`, `std::hash`). Read the calls, not every instruction.
- JS: native call, then its class, then the IPC registration, then preload.
- Diff inventories (list-exports, modules, `go version -m`) before diffing code.
- Rebuild the smallest equivalent and test it against the original.

## Install (only on request)
`brew` / `apt`/`dnf` / `pkg` `jadx apktool radare2 binwalk`. Linux also `strace ltrace`; BSD base has `llvm-objdump`, `ktrace`, `truss`. Windows: dumpbin, WinDbg, Dependencies, procmon. `npm i -g @electron/asar` · `dotnet tool install -g ilspycmd` · `cargo install cargo-audit`.
