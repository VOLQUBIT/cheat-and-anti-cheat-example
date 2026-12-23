// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include <windows.h>
#include <winioctl.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <string>
#include <vector>
#include "../include/acdemo.h"

namespace {

volatile bool g_stop = false;

struct Export {
    uintptr_t   address;
    const char* name;
};

struct Ntdll {
    uintptr_t           base = 0;
    uintptr_t           end = 0;
    std::vector<Export> exports;

    void Load() {
        auto image = reinterpret_cast<const uint8_t*>(GetModuleHandleW(L"ntdll.dll"));
        auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
        auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(image + dos->e_lfanew);
        auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        auto ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(image + dir.VirtualAddress);
        auto names = reinterpret_cast<const DWORD*>(image + ed->AddressOfNames);
        auto ordinals = reinterpret_cast<const WORD*>(image + ed->AddressOfNameOrdinals);
        auto functions = reinterpret_cast<const DWORD*>(image + ed->AddressOfFunctions);
        for (DWORD i = 0; i < ed->NumberOfNames; i++) {
            exports.push_back({reinterpret_cast<uintptr_t>(image) + functions[ordinals[i]],
                               reinterpret_cast<const char*>(image + names[i])});
        }
        std::sort(exports.begin(), exports.end(), [](auto& a, auto& b) { return a.address < b.address; });
        base = reinterpret_cast<uintptr_t>(image);
        end = base + nt->OptionalHeader.SizeOfImage;
    }

    std::string Describe(uintptr_t rip) const {
        char text[160];
        if (rip == 0) return "(unknown)";
        if (rip < base || rip >= end) {
            std::snprintf(text, sizeof(text), "0x%016llX  <-- NOT in ntdll (direct syscall?)",
                          static_cast<unsigned long long>(rip));
            return text;
        }
        auto it = std::upper_bound(exports.begin(), exports.end(), rip,
                                   [](uintptr_t v, const Export& e) { return v < e.address; });
        if (it == exports.begin()) return "ntdll+?";
        --it;
        auto stub = reinterpret_cast<const uint8_t*>(it->address);
        if (stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8) {
            uint32_t number;
            std::memcpy(&number, stub + 4, sizeof(number));
            std::snprintf(text, sizeof(text), "ntdll!%s+0x%llX  (syscall 0x%X)", it->name,
                          static_cast<unsigned long long>(rip - it->address), number);
        } else {
            std::snprintf(text, sizeof(text), "ntdll!%s+0x%llX", it->name,
                          static_cast<unsigned long long>(rip - it->address));
        }
        return text;
    }
};

std::string AccessToString(DWORD access) {
    static const struct { DWORD bit; const char* name; } kRights[] = {
        {PROCESS_TERMINATE, "TERMINATE"},
        {PROCESS_CREATE_THREAD, "CREATE_THREAD"},
        {PROCESS_VM_OPERATION, "VM_OPERATION"},
        {PROCESS_VM_READ, "VM_READ"},
        {PROCESS_VM_WRITE, "VM_WRITE"},
        {PROCESS_DUP_HANDLE, "DUP_HANDLE"},
        {PROCESS_CREATE_PROCESS, "CREATE_PROCESS"},
        {PROCESS_SET_QUOTA, "SET_QUOTA"},
        {PROCESS_SET_INFORMATION, "SET_INFORMATION"},
        {PROCESS_QUERY_INFORMATION, "QUERY_INFORMATION"},
        {PROCESS_SUSPEND_RESUME, "SUSPEND_RESUME"},
        {PROCESS_QUERY_LIMITED_INFORMATION, "QUERY_LIMITED_INFORMATION"},
        {SYNCHRONIZE, "SYNCHRONIZE"},
    };
    if ((access & PROCESS_ALL_ACCESS) == PROCESS_ALL_ACCESS) return "ALL_ACCESS";
    std::string s;
    for (auto& r : kRights) {
        if (access & r.bit) {
            if (!s.empty()) s += "|";
            s += r.name;
        }
    }
    return s.empty() ? "-" : s;
}

std::string PostureToString(unsigned long long flags) {
    static const struct { unsigned long long bit; const char* name; } kFlags[] = {
        {AcPostureSecureBoot, "SecureBoot"},
        {AcPostureSecureBootCapable, "SecureBootCapable"},
        {AcPostureDseEnabled, "DSE"},
        {AcPostureTestSigning, "TestSigning"},
        {AcPostureCodeIntegrityDebug, "CIDebug"},
        {AcPostureKernelDebugger, "KernelDebugger"},
        {AcPostureVbsRunning, "VBS"},
        {AcPostureHvciEnabled, "HVCI"},
        {AcPostureHvciStrict, "HVCI-Strict"},
        {AcPostureFirmwarePageProtect, "FirmwarePageProtection"},
        {AcPostureDmaProtectionAvail, "DMA-Available"},
        {AcPostureDmaProtectionInUse, "DMA-InUse(IOMMU)"},
        {AcPostureDmaGuardPolicy, "DmaGuardPolicy"},
    };
    std::string text;
    for (const auto& flag : kFlags) {
        if (flags & flag.bit) {
            if (!text.empty()) text += "|";
            text += flag.name;
        }
    }
    return text.empty() ? "-" : text;
}

std::string QueryStatusToString(unsigned long status) {
    static const struct { unsigned long bit; const char* name; } kQueries[] = {
        {AcQuerySecureBoot, "SecureBoot"},
        {AcQueryCodeIntegrity, "CodeIntegrity"},
        {AcQueryKernelDebugger, "KernelDebugger"},
        {AcQueryIsolatedUser, "IsolatedUserMode"},
        {AcQueryDmaProtection, "DmaProtection"},
        {AcQueryDmaGuard, "DmaGuard"},
        {AcQueryModules, "Modules"},
    };
    std::string text;
    for (const auto& query : kQueries) {
        if (status & query.bit) {
            if (!text.empty()) text += "|";
            text += query.name;
        }
    }
    return text.empty() ? "none" : text;
}

bool ReadPosture(HANDLE device, AC_POSTURE* posture) {
    DWORD bytes = 0;
    return DeviceIoControl(device, IOCTL_AC_GET_POSTURE, nullptr, 0, posture,
                           sizeof(*posture), &bytes, nullptr) != FALSE;
}

void PrintPosture(const AC_POSTURE& posture) {
    std::printf("posture       : 0x%016llX  %s\n", posture.Flags,
                PostureToString(posture.Flags).c_str());
    std::printf("CI options    : 0x%08lX\n", posture.CodeIntegrityOptions);
    std::printf("query failed  : 0x%08lX  (%s)\n", posture.QueryStatus,
                QueryStatusToString(posture.QueryStatus).c_str());
    std::printf("module count  : %lu\n", posture.ModuleCount);
    std::printf("module digest : ");
    for (unsigned char byte : posture.ModuleInventorySha256) std::printf("%02x", byte);
    std::printf("\n");
}

bool PrintModules(HANDLE device) {
    for (ULONG index = 0; index < 4096; index++) {
        AC_MODULE_INFO module{};
        DWORD bytes = 0;
        if (!DeviceIoControl(device, IOCTL_AC_GET_MODULE_INFO, &index, sizeof(index),
                             &module, sizeof(module), &bytes, nullptr)) {
            if (GetLastError() == ERROR_NOT_FOUND) {
                std::printf("modules       : %lu\n", index);
                return true;
            }
            std::printf("IOCTL_AC_GET_MODULE_INFO failed at index %lu: error %lu\n",
                        index, GetLastError());
            return false;
        }
        std::printf("[%03lu] %016llX %8lu  %s\n", module.Index, module.ImageBase,
                    module.ImageSize, module.FullPathName);
    }
    return true;
}

DWORD FindPid(const wchar_t* arg) {
    if (iswdigit(arg[0])) return std::wcstoul(arg, nullptr, 10);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{sizeof(pe)};
    DWORD pid = 0;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (_wcsicmp(pe.szExeFile, arg) == 0) { pid = pe.th32ProcessID; break; }
    }
    CloseHandle(snap);
    return pid;
}

void PrintEvent(const AC_EVENT& ev, const Ntdll& ntdll) {
    FILETIME utc, local;
    SYSTEMTIME st;
    utc.dwLowDateTime = static_cast<DWORD>(ev.Time);
    utc.dwHighDateTime = static_cast<DWORD>(ev.Time >> 32);
    FileTimeToLocalFileTime(&utc, &local);
    FileTimeToSystemTime(&local, &st);

    const DWORD vm = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
    std::printf("[%02d:%02d:%02d.%03d] #%llu %s  %s (pid %lu, tid %lu) -> pid %lu\n", st.wHour, st.wMinute,
                st.wSecond, st.wMilliseconds, ev.Seq, ev.Operation == AcOpCreate ? "handle-create   " : "handle-duplicate",
                ev.CallerName, ev.CallerPid, ev.CallerTid, ev.TargetPid);
    std::printf("    from   : %s\n", ntdll.Describe(static_cast<uintptr_t>(ev.UserRip)).c_str());
    std::printf("    access : 0x%08lX %s%s\n", ev.DesiredAccess, AccessToString(ev.DesiredAccess).c_str(),
                (ev.DesiredAccess & vm) ? "   <-- wants to touch memory!" : "");
    if (ev.GrantedAccess != ev.DesiredAccess) {
        std::printf("    PROTECT: stripped -> 0x%08lX %s\n", ev.GrantedAccess, AccessToString(ev.GrantedAccess).c_str());
    }
}

BOOL WINAPI OnCtrl(DWORD) {
    g_stop = true;
    return TRUE;
}

}

int wmain(int argc, wchar_t** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc != 2) {
        std::printf("usage: acmon.exe <pid | game.exe>\n");
        std::printf("       acmon.exe --posture\n");
        std::printf("       acmon.exe --modules\n");
        return 1;
    }

    HANDLE device = CreateFileW(AC_USER_PATH, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (device == INVALID_HANDLE_VALUE) {
        std::printf("cannot open %ls (error %lu). is acdrv.sys loaded? (run load.bat as admin)\n", AC_USER_PATH,
                    GetLastError());
        return 1;
    }

    if (_wcsicmp(argv[1], L"--posture") == 0) {
        AC_POSTURE posture{};
        const bool ok = ReadPosture(device, &posture);
        if (ok) PrintPosture(posture);
        CloseHandle(device);
        return ok ? 0 : 1;
    }
    if (_wcsicmp(argv[1], L"--modules") == 0) {
        const bool ok = PrintModules(device);
        CloseHandle(device);
        return ok ? 0 : 1;
    }

    const DWORD pid = FindPid(argv[1]);
    if (pid == 0) {
        std::printf("process not found: %ls\n", argv[1]);
        CloseHandle(device);
        return 1;
    }

    DWORD bytes = 0;
    AC_SET_TARGET target{pid};
    if (!DeviceIoControl(device, IOCTL_AC_SET_TARGET, &target, sizeof(target), nullptr, 0, &bytes, nullptr)) {
        const DWORD error = GetLastError();
        std::printf("IOCTL_AC_SET_TARGET failed: error %lu "
                    "(required kernel posture is unavailable)\n", error);
        AC_POSTURE posture{};
        if (ReadPosture(device, &posture)) PrintPosture(posture);
        CloseHandle(device);
        return 1;
    }
    std::printf("watching pid %lu (STRICT: strip VM_READ/VM_WRITE/VM_OPERATION). "
                "Ctrl+C to stop.\n\n", pid);

    Ntdll ntdll;
    ntdll.Load();
    SetConsoleCtrlHandler(OnCtrl, TRUE);

    unsigned long long expected = 0;
    bool first = true;
    static AC_EVENT events[64];
    while (!g_stop) {
        if (!DeviceIoControl(device, IOCTL_AC_GET_EVENTS, nullptr, 0, events, sizeof(events), &bytes, nullptr)) {
            std::printf("IOCTL_AC_GET_EVENTS failed: error %lu\n", GetLastError());
            break;
        }
        for (DWORD i = 0; i < bytes / sizeof(AC_EVENT); i++) {
            if (!first && events[i].Seq != expected) std::printf("    (%llu events dropped)\n", events[i].Seq - expected);
            first = false;
            expected = events[i].Seq + 1;
            PrintEvent(events[i], ntdll);
        }
        Sleep(100);
    }

    AC_SET_TARGET clear{0};
    DeviceIoControl(device, IOCTL_AC_SET_TARGET, &clear, sizeof(clear), nullptr, 0, &bytes, nullptr);
    CloseHandle(device);
    std::printf("stopped.\n");
    return 0;
}
