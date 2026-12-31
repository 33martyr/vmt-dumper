/*
vmt-dumper.cpp - read-only, live-process MSVC x64 vtable discovery.

The dumper's bitness must match the target: build and run this tool as x64.
MSVC (x64 Native Tools Command Prompt):
  cl /nologo /std:c++20 /O2 /EHsc /W4 vmt-dumper.cpp /Fe:vmt-dumper.exe /link psapi.lib
MinGW-w64:
  x86_64-w64-mingw32-g++ -std=c++20 -O2 -Wall -Wextra -static -municode vmt-dumper.cpp -o vmt-dumper.exe -lpsapi

Usage: vmt-dumper <pid|name> [--class S] [--module S] [--offsets] [--rva] [--json]
                  [--brief] [--list] [--loose] [--pick N] [--min N] [--max N]
Defaults: --min 4 --max 4096. Numeric arguments are unsigned decimal.
--list takes precedence over --json, which takes precedence over --offsets.
--brief affects only default output. --list ignores --class, --pick and --rva.
--rva puts "rva 0x..." first in default/--offsets headers; JSON/list ignore it.
--module scopes data scanning, not cross-module code/symbol resolution.
--loose accepts unverified RTTI, but still skips recognizable secondary tables.
Names have only the RTTI wrapper stripped; templates/namespaces remain mangled.

Text headers and JSON always include the vtable VA and module-relative RVA.
The dumper emits vtable RVAs + slot offsets, i.e. a base-address-independent
reference {module, vtable_rva, slot_offset}. RVAs survive ASLR/reloads of the
same image; after the binary is rebuilt or patched, the vtable must be located
again (for example by its RTTI class name).
*/

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <iterator>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#if !defined(_M_X64) && !defined(__x86_64__)
#error vmt-dumper must be built for x64.
#endif
static_assert(sizeof(void*) == 8, "The dumper and target must both be x64.");

using Address = std::uint64_t;
constexpr Address SLOT_SIZE = 8;

class Handle {
public:
    explicit Handle(HANDLE value) : value_(value) {}
    ~Handle() { if (valid()) CloseHandle(value_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    bool valid() const { return value_ && value_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const { return value_; }
private:
    HANDLE value_;
};

class Proc {
public:
    explicit Proc(DWORD pid)
        : handle(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid)) {
        if (!handle.valid()) {
            open_error = GetLastError();
            return;
        }
        SYSTEM_INFO info{};
        GetSystemInfo(&info);
        page_size = info.dwPageSize;
    }

    bool read(Address addr, void* buffer, size_t size) const {
        SIZE_T got = 0;
        return ReadProcessMemory(handle.get(), reinterpret_cast<LPCVOID>(addr),
                                 buffer, size, &got) != FALSE && got == size;
    }

    Handle handle;
    DWORD open_error = ERROR_SUCCESS;
    size_t page_size = 4096;
};

static std::string utf8(std::wstring_view text) {
    if (text.empty()) return {};
    const int length = static_cast<int>(text.size());
    const int count = WideCharToMultiByte(CP_UTF8, 0, text.data(), length,
                                         nullptr, 0, nullptr, nullptr);
    if (!count) return {};
    std::string result(static_cast<size_t>(count), '\0');
    if (!WideCharToMultiByte(CP_UTF8, 0, text.data(), length, result.data(), count,
                            nullptr, nullptr)) return {};
    return result;
}

static std::wstring wide(std::string_view text) {
    if (text.empty()) return {};
    const int length = static_cast<int>(text.size());
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                         text.data(), length, nullptr, 0);
    if (!count) return {};
    std::wstring result(static_cast<size_t>(count), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), length,
                            result.data(), count)) return {};
    return result;
}

static bool matches(std::wstring_view text, std::wstring_view filter, bool exact = false) {
    if (exact && text.size() != filter.size()) return false;
    if (filter.empty()) return !exact || text.empty();
    if (filter.size() > text.size()) return false;
    const size_t last = exact ? 0 : text.size() - filter.size();
    const int count = static_cast<int>(filter.size());
    for (size_t i = 0; i <= last; ++i) {
        if (CompareStringOrdinal(text.data() + i, count, filter.data(), count, TRUE)
            == CSTR_EQUAL) return true;
    }
    return false;
}

struct Range {
    Address lo = 0, hi = 0;
    bool contains(Address address) const { return lo <= address && address < hi; }
};

struct Module {
    std::string name;
    Address base = 0, size = 0;
    bool scan = false;
    std::vector<Range> code, data;
    std::vector<std::pair<std::uint32_t, std::string>> exports;

    bool has_rva(Address rva, Address length) const {
        return rva < size && length <= size - rva;
    }
    bool contains(Address address, Address length = 1) const {
        return address >= base && has_rva(address - base, length);
    }
};

static std::vector<Range> merge_ranges(std::vector<Range> ranges) {
    std::sort(ranges.begin(), ranges.end(), [](const Range& a, const Range& b) {
        return a.lo < b.lo;
    });
    std::vector<Range> merged;
    for (const auto& range : ranges) {
        if (range.lo >= range.hi) continue;
        if (!merged.empty() && range.lo <= merged.back().hi)
            merged.back().hi = std::max(merged.back().hi, range.hi);
        else
            merged.push_back(range);
    }
    return merged;
}

static bool in_ranges(const std::vector<Range>& ranges, Address address) {
    const auto it = std::upper_bound(ranges.begin(), ranges.end(), address,
        [](Address value, const Range& range) { return value < range.lo; });
    return it != ranges.begin() && std::prev(it)->contains(address);
}

static const Module* module_for(const std::vector<Module>& modules, Address address) {
    const auto it = std::upper_bound(modules.begin(), modules.end(), address,
        [](Address value, const Module& module) { return value < module.base; });
    if (it == modules.begin()) return nullptr;
    const Module& module = *std::prev(it);
    return module.contains(address) ? &module : nullptr;
}

template<class T>
static bool read_rva(const Proc& proc, const Module& module, Address rva, T& value) {
    return module.has_rva(rva, sizeof(value)) && proc.read(module.base + rva, &value, sizeof(value));
}

template<class T>
static bool read_array(const Proc& proc, const Module& module, std::uint32_t rva,
                       std::uint32_t count, std::vector<T>& values) {
    const Address bytes = static_cast<Address>(count) * sizeof(T);
    if (!rva || !count || !module.has_rva(rva, bytes)) return false;
    values.resize(count);
    return proc.read(module.base + rva, values.data(), static_cast<size_t>(bytes));
}

static std::optional<std::string> read_string(const Proc& proc, const Module& module, Address rva) {
    if (!module.has_rva(rva, 1)) return std::nullopt;
    // Page-sized boundaries avoid rejecting a short string before an unreadable page.
    constexpr size_t MAX_STRING = 64 * 1024;
    const Address end = module.base + rva + std::min<Address>(module.size - rva, MAX_STRING);
    Address cursor = module.base + rva;
    std::string result;
    char buffer[256];
    while (cursor < end) {
        const size_t count = static_cast<size_t>(std::min<Address>(
            std::min<Address>(sizeof(buffer), end - cursor), proc.page_size - cursor % proc.page_size));
        if (!proc.read(cursor, buffer, count)) return std::nullopt;
        const auto* terminator = static_cast<const char*>(std::memchr(buffer, '\0', count));
        if (terminator) {
            result.append(buffer, static_cast<size_t>(terminator - buffer));
            return result;
        }
        result.append(buffer, count);
        cursor += count;
    }
    return std::nullopt; // Never accept a truncated or unterminated RTTI/export name.
}

static void load_exports(const Proc& proc, Module& module, const IMAGE_DATA_DIRECTORY& directory) {
    if (!directory.VirtualAddress || directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
        !module.has_rva(directory.VirtualAddress, directory.Size)) return;
    IMAGE_EXPORT_DIRECTORY exports{};
    if (!read_rva(proc, module, directory.VirtualAddress, exports)) return;

    std::vector<std::uint32_t> names, functions;
    std::vector<std::uint16_t> ordinals;
    if (!read_array(proc, module, exports.AddressOfNames, exports.NumberOfNames, names) ||
        !read_array(proc, module, exports.AddressOfFunctions, exports.NumberOfFunctions, functions) ||
        !read_array(proc, module, exports.AddressOfNameOrdinals, exports.NumberOfNames, ordinals)) return;

    const Address forwarder_end = static_cast<Address>(directory.VirtualAddress) + directory.Size;
    for (size_t i = 0; i < names.size(); ++i) {
        if (ordinals[i] >= functions.size()) continue;
        const std::uint32_t rva = functions[ordinals[i]];
        if (!rva || !module.has_rva(rva, 1)) continue;
        if (rva >= directory.VirtualAddress && rva < forwarder_end) continue;
        auto name = read_string(proc, module, names[i]);
        if (name && !name->empty()) module.exports.emplace_back(rva, std::move(*name));
    }
    std::sort(module.exports.begin(), module.exports.end());
}

static bool load_module(const Proc& proc, Module& module) {
    IMAGE_DOS_HEADER dos{};
    if (!read_rva(proc, module, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < static_cast<LONG>(sizeof(dos))) return false;

    const Address nt_rva = static_cast<Address>(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    if (!read_rva(proc, module, nt_rva, nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        !nt.OptionalHeader.SizeOfImage) return false;

    module.size = std::min<Address>(module.size, nt.OptionalHeader.SizeOfImage);
    const Address sections_rva = nt_rva + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER)
                              + nt.FileHeader.SizeOfOptionalHeader;
    const Address section_bytes = static_cast<Address>(nt.FileHeader.NumberOfSections)
                                * sizeof(IMAGE_SECTION_HEADER);
    if (!nt.FileHeader.NumberOfSections || !module.has_rva(sections_rva, section_bytes) ||
        sections_rva + section_bytes > nt.OptionalHeader.SizeOfHeaders) return false;

    std::vector<IMAGE_SECTION_HEADER> sections(nt.FileHeader.NumberOfSections);
    if (!proc.read(module.base + sections_rva, sections.data(), static_cast<size_t>(section_bytes)))
        return false;
    for (const auto& section : sections) {
        const Address rva = section.VirtualAddress;
        if (rva >= module.size) continue;
        const Address length = std::min<Address>(module.size - rva,
            std::max(section.Misc.VirtualSize, section.SizeOfRawData));
        if (!length) continue;
        const Range range{module.base + rva, module.base + rva + length};
        if (section.Characteristics & IMAGE_SCN_MEM_EXECUTE)
            module.code.push_back(range);
        else if (section.Characteristics & IMAGE_SCN_MEM_READ)
            module.data.push_back(range);
    }
    if (nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT)
        load_exports(proc, module, nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]);
    return true;
}

static bool enum_modules(const Proc& proc, DWORD pid, std::wstring_view filter,
                         std::vector<Module>& modules) {
    HANDLE raw = INVALID_HANDLE_VALUE;
    // The loader may change while Toolhelp builds its snapshot.
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        raw = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (raw != INVALID_HANDLE_VALUE) break;
        const DWORD error = GetLastError();
        if (error != ERROR_BAD_LENGTH || attempt == 7) {
            std::fprintf(stderr, "module snapshot failed: GetLastError=%lu\n", error);
            return false;
        }
    }
    Handle snapshot(raw);
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Module32FirstW(snapshot.get(), &entry)) {
        const DWORD error = GetLastError();
        if (error == ERROR_NO_MORE_FILES) return true;
        std::fprintf(stderr, "Module32FirstW failed: GetLastError=%lu\n", error);
        return false;
    }
    do {
        std::wstring_view basename(entry.szModule);
        const auto slash = basename.find_last_of(L"\\/");
        if (slash != std::wstring_view::npos) basename.remove_prefix(slash + 1);
        Module module;
        module.name = utf8(basename);
        module.base = reinterpret_cast<Address>(entry.modBaseAddr);
        module.size = entry.modBaseSize;
        module.scan = matches(basename, filter);
        if (!module.size || module.base > std::numeric_limits<Address>::max() - module.size) continue;
        if (!load_module(proc, module) && module.scan)
            std::fprintf(stderr, "warning: cannot parse x64 PE headers for %s\n", module.name.c_str());
        modules.push_back(std::move(module));
    } while (Module32NextW(snapshot.get(), &entry));
    const DWORD error = GetLastError();
    if (error != ERROR_NO_MORE_FILES) {
        std::fprintf(stderr, "Module32NextW failed: GetLastError=%lu\n", error);
        return false;
    }
    std::sort(modules.begin(), modules.end(), [](const Module& a, const Module& b) {
        return a.base < b.base;
    });
    return true;
}

static bool decimal(std::wstring_view text, Address& value) {
    if (text.empty() || !std::all_of(text.begin(), text.end(), [](wchar_t c) {
        return c >= L'0' && c <= L'9';
    })) return false;
    const std::string number = utf8(text);
    const auto [end, error] = std::from_chars(number.data(), number.data() + number.size(), value);
    return error == std::errc{} && end == number.data() + number.size();
}

static DWORD find_pid(std::wstring_view target) {
    const bool by_pid = !target.empty() && std::all_of(target.begin(), target.end(), [](wchar_t c) {
        return c >= L'0' && c <= L'9';
    });
    Address requested = 0;
    if (by_pid && (!decimal(target, requested) || requested > std::numeric_limits<DWORD>::max())) {
        std::fprintf(stderr, "invalid PID: %s\n", utf8(target).c_str());
        return 0;
    }
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot.valid()) {
        const DWORD error = GetLastError();
        std::fprintf(stderr, "process snapshot failed: GetLastError=%lu\n", error);
        return 0;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot.get(), &entry)) {
        do {
            if (entry.th32ProcessID && (by_pid ? entry.th32ProcessID == requested
                                             : matches(entry.szExeFile, target)))
                return entry.th32ProcessID;
        } while (Process32NextW(snapshot.get(), &entry));
    }
    const DWORD error = GetLastError();
    if (error != ERROR_NO_MORE_FILES)
        std::fprintf(stderr, "process enumeration failed: GetLastError=%lu\n", error);
    else
        std::fprintf(stderr, "process not found: %s\n", utf8(target).c_str());
    return 0;
}

struct RTTICompleteObjectLocator64 {
    std::uint32_t signature;
    std::uint32_t offset;
    std::uint32_t cdOffset;
    std::uint32_t pTypeDescriptor;
    std::uint32_t pClassDescriptor;
    std::uint32_t pSelf;
};
static_assert(sizeof(RTTICompleteObjectLocator64) == 24);

struct Rtti {
    std::string name;
    bool secondary = false;
};

static Rtti read_rtti(const Proc& proc, Address locator, const Module& owner) {
    RTTICompleteObjectLocator64 col{};
    if (!owner.contains(locator, sizeof(col)) || !proc.read(locator, &col, sizeof(col)) ||
        col.signature != 1) return {};
    if (col.offset != 0) return {{}, true};
    constexpr Address TYPE_DESCRIPTOR_HEADER = 16; // vftable pointer + spare pointer, both x64.
    if (!col.pTypeDescriptor || !owner.has_rva(col.pTypeDescriptor, TYPE_DESCRIPTOR_HEADER + 1))
        return {};
    auto name = read_string(proc, owner, static_cast<Address>(col.pTypeDescriptor) + TYPE_DESCRIPTOR_HEADER);
    if (!name || name->empty() || wide(*name).empty()) return {};
    if (name->starts_with(".?AV") || name->starts_with(".?AU") || name->starts_with(".?AT"))
        name->erase(0, 4);
    if (name->ends_with("@@")) name->resize(name->size() - 2);
    return {std::move(*name), false};
}

struct Vtable {
    Address addr = 0;
    const Module* owner = nullptr;
    std::string cls;
    std::vector<Address> fns;
};

static std::vector<Address> walk_entries(const Proc& proc, const Module& owner, Address start,
                                         size_t maximum, const std::vector<Range>& code) {
    std::vector<Address> entries;
    Address cursor = start;
    // Read whole vtables in page-bounded batches rather than one 8-byte slot per
    // ReadProcessMemory. A page is all-or-nothing readable, so staying inside one
    // page keeps the stop-at-first-non-code semantics identical to a per-slot walk.
    Address buffer[64];
    while (entries.size() < maximum && owner.contains(cursor, SLOT_SIZE)) {
        const Address left = std::min<Address>(owner.base + owner.size - cursor,
                                               proc.page_size - cursor % proc.page_size);
        const size_t count = std::min({static_cast<size_t>(left / SLOT_SIZE), std::size(buffer),
                                       maximum - entries.size()});
        if (!count || !proc.read(cursor, buffer, count * SLOT_SIZE)) break;
        for (size_t i = 0; i < count; ++i) {
            if (!in_ranges(code, buffer[i])) return entries;
            entries.push_back(buffer[i]);
        }
        cursor += count * SLOT_SIZE;
    }
    return entries;
}

static bool readable(const MEMORY_BASIC_INFORMATION& info) {
    if (info.State != MEM_COMMIT || (info.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
    switch (info.Protect & 0xff) {
    case PAGE_READONLY: case PAGE_READWRITE: case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ: case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

static std::vector<Vtable> discover(const Proc& proc, const std::vector<Module>& modules,
                                    bool loose, size_t minimum, size_t maximum) {
    std::vector<Range> code, data;
    for (const auto& module : modules) {
        // All modules supply code ranges: an in-scope table can call into another DLL.
        code.insert(code.end(), module.code.begin(), module.code.end());
        if (module.scan) data.insert(data.end(), module.data.begin(), module.data.end());
    }
    code = merge_ranges(std::move(code));
    data = merge_ranges(std::move(data));
    std::vector<Vtable> tables;
    if (code.empty() || data.empty()) return tables;

    constexpr size_t CHUNK = 64 * 1024;
    std::vector<unsigned char> buffer(CHUNK);
    for (const auto& range : data) {
        Address cursor = range.lo;
        cursor += std::min<Address>((SLOT_SIZE - cursor % SLOT_SIZE) % SLOT_SIZE, range.hi - cursor);
        while (range.hi - cursor >= SLOT_SIZE) {
            MEMORY_BASIC_INFORMATION info{};
            if (!VirtualQueryEx(proc.handle.get(), reinterpret_cast<LPCVOID>(cursor), &info, sizeof(info))) {
                cursor += std::min<Address>(proc.page_size - cursor % proc.page_size, range.hi - cursor);
                continue;
            }
            const Address region_base = reinterpret_cast<Address>(info.BaseAddress);
            if (!info.RegionSize || region_base > std::numeric_limits<Address>::max() - info.RegionSize) break;
            const Address end = std::min<Address>(range.hi, region_base + info.RegionSize);
            if (end <= cursor) break;
            if (!readable(info)) {
                cursor = end;
                continue;
            }
            while (end - cursor >= SLOT_SIZE) {
                size_t count = static_cast<size_t>(std::min<Address>(CHUNK, end - cursor)) & ~size_t{7};
                if (!proc.read(cursor, buffer.data(), count)) {
                    // A live protection change must not discard the rest of a large chunk.
                    count = std::min(count, proc.page_size - static_cast<size_t>(cursor % proc.page_size));
                    if (!proc.read(cursor, buffer.data(), count)) {
                        cursor += count;
                        continue;
                    }
                }
                Address previous = 0;
                bool have_previous = cursor >= SLOT_SIZE && proc.read(cursor - SLOT_SIZE, &previous, sizeof(previous));
                bool previous_code = have_previous && in_ranges(code, previous);
                for (size_t offset = 0; offset + SLOT_SIZE <= count; offset += SLOT_SIZE) {
                    Address value = 0;
                    std::memcpy(&value, buffer.data() + offset, sizeof(value));
                    const bool current_code = in_ranges(code, value);
                    const bool candidate = current_code && have_previous && !previous_code;
                    const Address locator = previous; // The qword at candidate[-8].
                    previous = value;
                    have_previous = true;
                    previous_code = current_code;
                    if (!candidate) continue;

                    const Address address = cursor + offset;
                    const Module* owner = module_for(modules, address);
                    if (!owner || !owner->scan) continue;
                    auto rtti = read_rtti(proc, locator, *owner);
                    if (rtti.secondary || (rtti.name.empty() && !loose)) continue;
                    auto entries = walk_entries(proc, *owner, address, maximum, code);
                    if (entries.size() < (rtti.name.empty() ? minimum : size_t{1})) continue;
                    tables.push_back({address, owner, std::move(rtti.name), std::move(entries)});
                }
                cursor += count;
            }
            cursor = end;
        }
    }
    std::sort(tables.begin(), tables.end(), [](const Vtable& a, const Vtable& b) {
        return a.addr < b.addr;
    });
    return tables;
}

static std::string hex(Address value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
    return buffer;
}

static std::string resolve(const std::vector<Module>& modules, Address address) {
    const Module* module = module_for(modules, address);
    if (!module) return hex(address);
    const Address rva = address - module->base;
    const auto it = std::upper_bound(module->exports.begin(), module->exports.end(), rva,
        [](Address value, const auto& entry) { return value < entry.first; });
    if (it != module->exports.begin()) {
        const auto& symbol = *std::prev(it);
        const Address delta = rva - symbol.first;
        if (delta < 0x100000) return module->name + "!" + symbol.second + "+" + hex(delta);
    }
    return module->name + "+" + hex(rva);
}

static void print_json_string(std::string_view text) {
    std::putchar('"');
    for (unsigned char c : text) {
        switch (c) {
        case '"': std::fputs("\\\"", stdout); break;
        case '\\': std::fputs("\\\\", stdout); break;
        case '\b': std::fputs("\\b", stdout); break;
        case '\f': std::fputs("\\f", stdout); break;
        case '\n': std::fputs("\\n", stdout); break;
        case '\r': std::fputs("\\r", stdout); break;
        case '\t': std::fputs("\\t", stdout); break;
        default:
            if (c < 0x20) std::printf("\\u%04x", static_cast<unsigned>(c));
            else std::putchar(c);
        }
    }
    std::putchar('"');
}

static void print_list(const std::vector<Module>& modules, const std::vector<Vtable>& tables) {
    struct Row { const Module* module; size_t total, named; };
    std::vector<Row> rows;
    for (const auto& module : modules) {
        if (!module.scan) continue;
        Row row{&module, 0, 0};
        for (const auto& table : tables) {
            if (table.owner != &module) continue;
            ++row.total;
            if (!table.cls.empty()) ++row.named;
        }
        rows.push_back(row);
    }
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
        if (a.total != b.total) return a.total > b.total;
        if (a.module->name != b.module->name) return a.module->name < b.module->name;
        return a.module->base < b.module->base;
    });
    std::printf("%-32s %8s %8s\n", "module", "vtables", "named");
    for (const auto& row : rows)
        std::printf("%-32s %8zu %8zu\n", row.module->name.c_str(), row.total, row.named);
}

static void usage(FILE* stream) {
    std::fputs(
        "usage: vmt-dumper <pid|name> [--class S] [--module S] [--offsets] [--rva]\n"
        "                     [--json] [--brief] [--list] [--loose]\n"
        "                     [--pick N] [--min N] [--max N]\n"
        "  Target: x64 PID or case-insensitive executable-name substring (first match).\n"
        "  --class S   Case-insensitive substring; prefix '=' for an exact match.\n"
        "  --module S  Scan matching module basenames only (case-insensitive).\n"
        "  --offsets   Print byte offsets (index * 8) and indices for every slot.\n"
        "  --rva       Start default/--offsets headers with rva 0x...; slots unchanged.\n"
        "              Ignored by --json (RVA always emitted) and --list.\n"
        "  --json      Emit an array; addresses and RVAs are hexadecimal strings.\n"
        "  --brief     Headers only in default mode.\n"
        "  --list      Module counts only; ignores --class, --pick and output modes.\n"
        "  --loose     Also accept unnamed tables without verified primary RTTI.\n"
        "  --pick N    Select one 0-based result after class filtering/address sorting.\n"
        "  --min N     Minimum unnamed-table entries (positive decimal; default 4).\n"
        "  --max N     Maximum entries per table (positive decimal; default 4096).\n",
        stream);
}

int wmain(int argc, wchar_t** argv) try {
    if (argc < 2) { usage(stderr); return 1; }
    if (std::wstring_view(argv[1]) == L"--help") { usage(stdout); return 0; }
    const std::wstring_view target(argv[1]);
    if (target.empty() || target.starts_with(L"--")) { usage(stderr); return 1; }

    bool json = false, loose = false, brief = false, offsets = false, list = false;
    bool rva_first = false;
    std::wstring class_filter, module_filter;
    size_t minimum = 4, maximum = 4096;
    std::optional<size_t> pick;
    for (int i = 2; i < argc; ++i) {
        const std::wstring_view option(argv[i]);
        if (option == L"--json") json = true;
        else if (option == L"--loose") loose = true;
        else if (option == L"--brief") brief = true;
        else if (option == L"--offsets") offsets = true;
        else if (option == L"--rva") rva_first = true;
        else if (option == L"--list") list = true;
        else if (option == L"--class" || option == L"--module" || option == L"--min" ||
                 option == L"--max" || option == L"--pick") {
            if (i + 1 >= argc || std::wstring_view(argv[i + 1]).starts_with(L"--")) {
                std::fprintf(stderr, "missing value for %s\n", utf8(option).c_str());
                usage(stderr);
                return 1;
            }
            const std::wstring_view value(argv[++i]);
            if (option == L"--class") class_filter = value;
            else if (option == L"--module") module_filter = value;
            else {
                Address number = 0;
                if (!decimal(value, number) || number > std::numeric_limits<size_t>::max() ||
                    (option != L"--pick" && number == 0)) {
                    std::fprintf(stderr, "invalid value for %s: %s\n", utf8(option).c_str(), utf8(value).c_str());
                    return 1;
                }
                if (option == L"--min") minimum = static_cast<size_t>(number);
                else if (option == L"--max") maximum = static_cast<size_t>(number);
                else pick = static_cast<size_t>(number);
            }
        } else {
            std::fprintf(stderr, "unknown option: %s\n", utf8(option).c_str());
            usage(stderr);
            return 1;
        }
    }

    const DWORD pid = find_pid(target);
    if (!pid) return 1;
    Proc proc(pid);
    if (!proc.handle.valid()) {
        std::fprintf(stderr, "OpenProcess(%lu) failed: GetLastError=%lu\n", pid, proc.open_error);
        return 1;
    }
    BOOL wow64 = FALSE;
    if (!IsWow64Process(proc.handle.get(), &wow64)) {
        const DWORD error = GetLastError();
        std::fprintf(stderr, "IsWow64Process failed: GetLastError=%lu\n", error);
        return 1;
    }
    if (wow64) {
        std::fputs("target is not x64; the dumper and target bitness must match\n", stderr);
        return 1;
    }

    std::vector<Module> modules;
    if (!enum_modules(proc, pid, module_filter, modules)) return 1;
    const auto tables = discover(proc, modules, loose, minimum, maximum);
    if (list) { print_list(modules, tables); return 0; }

    const bool exact = !class_filter.empty() && class_filter.front() == L'=';
    std::wstring_view filter(class_filter);
    if (exact) filter.remove_prefix(1);
    std::vector<const Vtable*> hits;
    for (const auto& table : tables) {
        if (class_filter.empty() || (!table.cls.empty() && matches(wide(table.cls), filter, exact)))
            hits.push_back(&table);
    }
    if (!class_filter.empty() && hits.empty()) {
        std::fprintf(stderr, "no vtables matched class filter '%s'\n", utf8(class_filter).c_str());
        return 2;
    }
    const size_t total_hits = hits.size();
    if (pick) {
        if (*pick >= hits.size()) {
            std::fprintf(stderr, "pick %zu out of range (%zu matches)\n", *pick, hits.size());
            return 2;
        }
        const Vtable* chosen = hits[*pick];
        hits.assign(1, chosen);
    }

    if (json) {
        std::fputs("[\n", stdout);
        for (size_t n = 0; n < hits.size(); ++n) {
            const Vtable& table = *hits[n];
            std::printf("  {\"addr\":\"%s\",\"rva\":\"%s\",\"module\":", hex(table.addr).c_str(),
                        hex(table.addr - table.owner->base).c_str());
            print_json_string(table.owner->name);
            std::fputs(",\"class\":", stdout);
            if (table.cls.empty()) std::fputs("null", stdout);
            else print_json_string(table.cls);
            std::fputs(",\"vftable\":[", stdout);
            for (size_t i = 0; i < table.fns.size(); ++i)
                std::printf("%s\"%s\"", i ? "," : "", hex(table.fns[i]).c_str());
            std::printf("]}%s\n", n + 1 == hits.size() ? "" : ",");
        }
        std::fputs("]\n", stdout);
    } else {
        for (const Vtable* hit : hits) {
            const Vtable& table = *hit;
            const std::string rva = hex(table.addr - table.owner->base);
            if (rva_first) std::printf("rva %s  ", rva.c_str());
            std::printf("%s  vtable %s", table.owner->name.c_str(), hex(table.addr).c_str());
            if (!rva_first) std::printf("  rva %s", rva.c_str());
            std::printf("  class=%s  entries=%zu\n", table.cls.c_str(), table.fns.size());
            if (!offsets && brief) continue;
            for (size_t i = 0; i < table.fns.size(); ++i) {
                if (offsets) std::printf("  +0x%03zx  #%zu  ", i * static_cast<size_t>(SLOT_SIZE), i);
                else std::printf("  [%3zu] ", i);
                std::printf("%s  %s\n", hex(table.fns[i]).c_str(), resolve(modules, table.fns[i]).c_str());
            }
            std::putchar('\n');
        }
        std::fprintf(stderr, "%zu vtables matched", total_hits);
        if (pick) std::fprintf(stderr, " (showing --pick %zu)", *pick);
        std::fputc('\n', stderr);
    }
    return 0;
} catch (const std::exception& error) {
    std::fprintf(stderr, "vmt-dumper: %s\n", error.what());
    return 1;
}
