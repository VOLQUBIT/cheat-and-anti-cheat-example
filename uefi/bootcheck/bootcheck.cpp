// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include <windows.h>
#include <tbs.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>
#include "../include/preboot_trace.h"

#pragma comment(lib, "tbs.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

constexpr wchar_t kGlobalVariableGuid[] = L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";

bool EnablePrivilege(const wchar_t* name) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) return false;
    TOKEN_PRIVILEGES tp{1};
    LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid);
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(token, FALSE, &tp, 0, nullptr, nullptr);
    const bool ok = GetLastError() == ERROR_SUCCESS;
    CloseHandle(token);
    return ok;
}

int ReadSecureBoot() {
    BYTE value = 0;
    if (GetFirmwareEnvironmentVariableW(L"SecureBoot", kGlobalVariableGuid, &value, sizeof(value)) == 0) return -1;
    return value;
}

struct CodeIntegrity { bool testSigning, debugMode, hvci; };

CodeIntegrity ReadCodeIntegrity() {
    struct { ULONG Length; ULONG CodeIntegrityOptions; } info{sizeof(info), 0};
    constexpr auto SystemCodeIntegrityInformation = static_cast<SYSTEM_INFORMATION_CLASS>(103);
    NtQuerySystemInformation(SystemCodeIntegrityInformation, &info, sizeof(info), nullptr);
    return {(info.CodeIntegrityOptions & 0x02) != 0,
            (info.CodeIntegrityOptions & 0x80) != 0,
            (info.CodeIntegrityOptions & 0x400) != 0};
}

constexpr uint32_t EV_EFI_BOOT_SERVICES_APPLICATION = 0x80000003;
constexpr uint16_t TPM_ALG_SHA256 = 0x000B;

struct BootApp {
    uint32_t     pcr;
    std::wstring path;
    std::string  sha256;
};

template <typename T>
bool Read(const std::vector<BYTE>& log, size_t& off, T* out) {
    if (off + sizeof(T) > log.size()) return false;
    std::memcpy(out, log.data() + off, sizeof(T));
    off += sizeof(T);
    return true;
}

std::wstring FilePathFromDevicePath(const BYTE* dp, size_t size) {
    std::wstring path;
    for (size_t off = 0; off + 4 <= size;) {
        const uint8_t type = dp[off], subType = dp[off + 1];
        const uint16_t len = static_cast<uint16_t>(dp[off + 2] | (dp[off + 3] << 8));
        if (len < 4 || off + len > size || type == 0x7F) break;
        if (type == 0x04 && subType == 0x04) {
            std::wstring node(reinterpret_cast<const wchar_t*>(dp + off + 4), (len - 4) / sizeof(wchar_t));
            while (!node.empty() && node.back() == L'\0') node.pop_back();
            if (!path.empty() && path.back() != L'\\' && !node.empty() && node.front() != L'\\') path += L'\\';
            path += node;
        }
        off += len;
    }
    return path.empty() ? L"(no file path: loaded from memory or firmware volume)" : path;
}

bool ReadBootApps(std::vector<BootApp>* apps, std::string* error) {
    UINT32 size = 0;
    if (Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, nullptr, &size) != TBS_SUCCESS || size == 0) {
        *error = "no TCG log (TPM not available?)";
        return false;
    }
    std::vector<BYTE> log(size);
    if (Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, log.data(), &size) != TBS_SUCCESS) {
        *error = "Tbsi_Get_TCG_Log_Ex failed";
        return false;
    }
    log.resize(size);

    size_t off = 0;
    uint32_t pcr, type, eventSize;
    BYTE sha1[20];
    if (!Read(log, off, &pcr) || !Read(log, off, &type) || !Read(log, off, &sha1) || !Read(log, off, &eventSize)) {
        *error = "broken log header";
        return false;
    }
    const size_t specStart = off;
    if (eventSize < 28 || std::memcmp(log.data() + specStart, "Spec ID Event03", 15) != 0) {
        *error = "not a TPM 2.0 crypto-agile log";
        return false;
    }
    uint32_t algCount;
    std::memcpy(&algCount, log.data() + specStart + 24, 4);
    std::vector<std::pair<uint16_t, uint16_t>> algs;
    for (uint32_t i = 0; i < algCount; i++) {
        uint16_t id, digestSize;
        std::memcpy(&id, log.data() + specStart + 28 + i * 4, 2);
        std::memcpy(&digestSize, log.data() + specStart + 28 + i * 4 + 2, 2);
        algs.push_back({id, digestSize});
    }
    off = specStart + eventSize;

    while (off < log.size()) {
        uint32_t digestCount;
        if (!Read(log, off, &pcr) || !Read(log, off, &type) || !Read(log, off, &digestCount)) break;
        std::string sha256;
        for (uint32_t i = 0; i < digestCount; i++) {
            uint16_t id;
            if (!Read(log, off, &id)) return true;
            uint16_t digestSize = 0;
            for (auto& a : algs) if (a.first == id) digestSize = a.second;
            if (digestSize == 0 || off + digestSize > log.size()) return true;
            if (id == TPM_ALG_SHA256) {
                char hex[3];
                for (int b = 0; b < digestSize; b++) {
                    std::snprintf(hex, sizeof(hex), "%02x", log[off + b]);
                    sha256 += hex;
                }
            }
            off += digestSize;
        }
        if (!Read(log, off, &eventSize) || off + eventSize > log.size()) break;
        if (type == EV_EFI_BOOT_SERVICES_APPLICATION && eventSize >= 32) {
            uint64_t dpLength;
            std::memcpy(&dpLength, log.data() + off + 24, 8);
            if (32 + dpLength <= eventSize) {
                apps->push_back({pcr, FilePathFromDevicePath(log.data() + off + 32, static_cast<size_t>(dpLength)), sha256});
            }
        }
        off += eventSize;
    }
    return true;
}

bool IsWindowsBootManager(const std::wstring& path) {
    std::wstring lower;
    for (wchar_t c : path) lower += static_cast<wchar_t>(towlower(c));
    return lower == L"\\efi\\microsoft\\boot\\bootmgfw.efi" || lower == L"\\efi\\boot\\bootx64.efi";
}

}

int wmain() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (!EnablePrivilege(SE_SYSTEM_ENVIRONMENT_NAME)) {
        std::printf("SeSystemEnvironmentPrivilege is not available. run as administrator.\n");
        return 1;
    }
    std::vector<std::string> findings;

    const int secureBoot = ReadSecureBoot();
    std::printf("[1] Secure Boot      : %s\n", secureBoot == 1 ? "on" : secureBoot == 0 ? "OFF" : "not supported (legacy BIOS?)");
    if (secureBoot != 1) findings.push_back("Secure Boot is off: unsigned code may have run before the OS");

    const CodeIntegrity ci = ReadCodeIntegrity();
    std::printf("[2] test signing     : %s\n", ci.testSigning ? "ON" : "off");
    std::printf("    kernel debugging : %s\n", ci.debugMode ? "ON" : "off");
    std::printf("    HVCI             : %s\n", ci.hvci ? "on" : "off");
    if (ci.testSigning) findings.push_back("test signing is on: self-signed kernel drivers can be loaded");
    if (ci.debugMode) findings.push_back("kernel debugging is on");

    AcDemoPrebootTrace trace{};
    DWORD attributes = 0;
    const DWORD got = GetFirmwareEnvironmentVariableExW(ACDEMO_TRACE_VARIABLE, ACDEMO_TRACE_GUID_STRING, &trace,
                                                        sizeof(trace), &attributes);
    if (got >= sizeof(trace) && std::wcsncmp(trace.Magic, L"ACDEMO", 6) == 0) {
        std::printf("[3] preboot trace    : FOUND  ran at %04u-%02u-%02u %02u:%02u:%02u (firmware clock), "
                    "image @ 0x%llX (%llu bytes), SecureBoot=%u, attributes=0x%lX\n",
                    trace.Year, trace.Month, trace.Day, trace.Hour, trace.Minute, trace.Second, trace.ImageBase,
                    trace.ImageSize, trace.SecureBoot, attributes);
        findings.push_back("preboot.efi ran before Windows in this boot");
    } else {
        std::printf("[3] preboot trace    : none (error %lu)\n", GetLastError());
    }

    std::vector<BootApp> apps;
    std::string error;
    std::printf("[4] measured boot    : EFI applications the firmware loaded in this boot (TCG log)\n");
    if (ReadBootApps(&apps, &error)) {
        for (const BootApp& app : apps) {
            const bool known = IsWindowsBootManager(app.path);
            std::printf("    PCR%-2u %ls\n          sha256 %s%s\n", app.pcr, app.path.c_str(), app.sha256.c_str(),
                        known ? "" : "   <-- not the Windows Boot Manager!");
            if (!known) findings.push_back("unknown EFI application in the measured boot log");
        }
        if (apps.empty()) std::printf("    (no EV_EFI_BOOT_SERVICES_APPLICATION events)\n");
    } else {
        std::printf("    unavailable: %s\n", error.c_str());
    }

    std::printf("\nverdict: %s\n", findings.empty() ? "boot looks trusted" : "UNTRUSTED BOOT (an anti-cheat would refuse to start)");
    for (const std::string& f : findings) std::printf("  - %s\n", f.c_str());
    return findings.empty() ? 0 : 2;
}
