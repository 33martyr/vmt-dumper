# vmt-dumper

**Read-only discovery of C++ virtual method tables (vtables) in a live x64 Windows process.** vmt-dumper scans a running MSVC-compiled process, finds its vtables through RTTI, and prints each class name with its virtual-function slots, their byte offsets and a symbolic label for every slot.

`C++20` · `Win32 API` · single source file, no dependencies beyond `psapi`

---

## The problem

When you reverse-engineer or debug a closed-source C++ program, the interesting behaviour usually sits behind virtual calls such as `obj->vtbl[7](...)`. To understand or instrument it, you need to know:

- which classes exist in a module and where their vtables live,
- how many virtual functions each class has, and at which slot offset,
- what each slot points to.

Doing this by hand in a disassembler is slow, and the results stop matching every time the binary is rebuilt or rebased. vmt-dumper gives you the full list in seconds from the running process. It reports **module-relative RVAs**, so the results stay valid across ASLR and reloads of the same image.

## How it works

1. **Target and modules.** The tool resolves the target by PID or executable name (Toolhelp32), opens it with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` only, and rejects WOW64 (32-bit) targets. It then reads every module's PE headers *from the target's memory* to classify sections into **code** (executable) and **data** (readable, non-executable) ranges, and loads each module's export table.
2. **Candidate scan.** It walks the data sections of the selected modules (`--module`) in 64 KiB chunks. Before each chunk it checks the region with `VirtualQueryEx`, skipping guard and no-access pages. A vtable candidate is a qword that points into code **and** is preceded by a qword that does not. This is the MSVC x64 layout, where `vftable[-1]` holds the RTTI Complete Object Locator.
3. **RTTI verification.** The qword before the candidate is read as an `RTTICompleteObjectLocator` (x64, signature `1`, image-relative offsets). The locator must sit inside the owning module and have `offset == 0`, which skips secondary (multiple-inheritance) vtables. Its `TypeDescriptor` name must be a readable, NUL-terminated string. The `.?AV` / `.?AU` / `.?AT` wrapper is then stripped from the name.
4. **Slot walk.** Consecutive qwords are taken as slots for as long as each one points into any module's code section, up to `--max` entries. A table can therefore point into another DLL.
5. **Symbolisation.** Each slot is labelled `module!nearest_export+0xN`, or `module+rva` when no export is close enough.

`--loose` also accepts tables with no verifiable RTTI (minimum `--min` slots), for binaries compiled with `/GR-`.

### Engineering notes

- **Strictly read-only.** The tool never writes to the target, injects code or suspends threads. The only access rights it requests are query and VM-read.
- **Robust against a live target.** Module snapshots are retried when the loader is changing (`ERROR_BAD_LENGTH`). A failed chunk read falls back to page-sized reads, so one page whose protection changed mid-scan doesn't discard the rest. Strings are read page-by-page and rejected if truncated or unterminated.
- **Bounds-checked parsing.** Every RVA read is validated against the module's real `SizeOfImage`, including PE headers, section tables, export arrays and RTTI structures. Malformed or hostile images therefore can't cause out-of-module reads.
- **Efficient lookups.** Code ranges are merged and sorted, so testing whether a pointer is in code is a binary search. Modules are sorted by base address for fast owner lookup.
- RAII handle wrapper, no raw `new`/`delete`, `/W4` clean.

## Example output

Real runs against `explorer.exe` on Windows 10, limited to `msvcp_win.dll`. Absolute addresses will differ on your machine; the RVAs will not.

**Per-module overview** (`--list`):

```text
PS> .\vmt-dumper.exe explorer.exe --list
module                            vtables    named
UIRibbon.dll                          786      786
cscui.dll                             107      107
wincorlib.DLL                          93       93
msvcp_win.dll                          85       85
...
```

**One class with slot offsets** (`--class` with `=` for an exact match, plus `--offsets`):

```text
PS> .\vmt-dumper.exe explorer.exe --module msvcp_win.dll --class '=?$ctype@_W@std' --offsets
msvcp_win.dll  vtable 0x7ffe14fd5a28  rva 0x55a28  class=?$ctype@_W@std  entries=15
  +0x000  #0  0x7ffe14f89480  msvcp_win.dll!?_Locimp_ctor@_Locimp@locale@std@@CAXPEAV123@AEBV123@@Z+0xa40
  +0x008  #1  0x7ffe14f8faf0  msvcp_win.dll!?_Incref@facet@locale@std@@UEAAXXZ+0x0
  +0x010  #2  0x7ffe14f8f7a0  msvcp_win.dll!?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ+0x0
  +0x018  #3  0x7ffe14fa7760  msvcp_win.dll!?do_is@?$ctype@_W@std@@MEBAPEB_WPEB_W0PEAF@Z+0x0
  +0x020  #4  0x7ffe14f8fc40  msvcp_win.dll!?do_is@?$ctype@_W@std@@MEBA_NF_W@Z+0x0
  ...
1 vtables matched
```

Slots `#1`–`#4` resolve exactly to their exported methods (`+0x0`). Slot `#0` is not exported, so it is labelled relative to the nearest preceding export.

**Machine-readable** (`--json`):

```json
[
  {"addr":"0x7ffe14fd5928","rva":"0x55928","module":"msvcp_win.dll","class":"?$ctype@G@std",
   "vftable":["0x7ffe14f896a0","0x7ffe14f8faf0","0x7ffe14f8f7a0", "..."]}
]
```

## Build

The tool must be built as **x64** (enforced at compile time), and the target must also be x64.

**Visual Studio (2022 or newer):** open `vmt-dumper.sln` and build `Release | x64`. The project uses the IDE's default platform toolset, so it builds without retargeting.

**Command line** (x64 Native Tools prompt):

```powershell
cl /nologo /std:c++20 /O2 /EHsc /W4 vmt-dumper.cpp /Fe:vmt-dumper.exe /link psapi.lib
```

**MinGW-w64:**

```sh
x86_64-w64-mingw32-g++ -std=c++20 -O2 -Wall -Wextra -static -municode vmt-dumper.cpp -o vmt-dumper.exe -lpsapi
```

## Usage

```text
vmt-dumper <pid|name> [--class S] [--module S] [--offsets] [--rva] [--json]
                      [--brief] [--list] [--loose] [--pick N] [--min N] [--max N]
```

| Option | Effect |
|---|---|
| `<pid\|name>` | Target PID, or case-insensitive substring of the executable name (first match) |
| `--module S` | Scan only modules whose name contains `S` |
| `--class S` | Filter by class name (substring; prefix `=` for exact match) |
| `--offsets` | Print byte offset (`index × 8`) and index for every slot |
| `--rva` | Put the RVA first in text headers |
| `--json` | JSON array output (VA, RVA, module, class, slots) |
| `--brief` | Headers only |
| `--list` | Per-module vtable counts only |
| `--pick N` | Select the N-th match (0-based) |
| `--loose` | Also accept tables without verified RTTI |
| `--min N` / `--max N` | Slot-count bounds (defaults 4 / 4096) |

Exit codes: `0` success; `1` bad arguments, process not found or not openable, or a 32-bit target; `2` no class matched or `--pick` out of range. Targets running at a higher integrity level need an elevated prompt.

## Use cases

- **Reverse engineering and interoperability:** map the class layout of a closed-source binary before deeper static analysis.
- **Malware and security analysis:** get a fast inventory of a sample's C++ classes and their virtual dispatch from a live process, without attaching a debugger.
- **Vtable-hook auditing:** dump a table and compare each slot with the module's code ranges and exports. A slot that resolves outside its expected module is worth a closer look.
- **Stable references across builds:** RVA + slot offset is a base-independent reference that can be re-located in later versions of a binary.

## Limitations

- Supports **MSVC x64 RTTI only**. GCC/Clang Itanium-ABI binaries and 32-bit targets are out of scope.
- Class names are shown with only the RTTI wrapper removed. Templates and namespaces stay in MSVC-decorated form (for example `?$ctype@_W@std`).
- Slot labels use the nearest **export**, not PDB symbols. For non-exported functions, `+0xN` is a locating hint, not the real function name.
- Without `--loose`, binaries built with RTTI disabled (`/GR-`) report few or no vtables.
