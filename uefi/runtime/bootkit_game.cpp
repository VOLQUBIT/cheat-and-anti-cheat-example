// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <vector>

#include "../include/runtime_demo.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "psapi.lib")

namespace {

struct Candidate {
    uint64_t address;
    int32_t last;
};

struct KernelApi {
    uint64_t ntoskrnlBase = 0;
    uint64_t psLookupProcessByProcessId = 0;
    uint64_t mmCopyVirtualMemory = 0;
    uint64_t obDereferenceObject = 0;
    uint64_t psGetCurrentProcess = 0;

    bool Ready() const {
        return ntoskrnlBase && psLookupProcessByProcessId &&
            mmCopyVirtualMemory && obDereferenceObject &&
            psGetCurrentProcess;
    }
};

bool EnablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(
            GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) {
        return false;
    }
    LUID luid{};
    BOOL ok = LookupPrivilegeValueW(nullptr, name, &luid);
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Luid = luid;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (ok) {
        ok = AdjustTokenPrivileges(
            token, FALSE, &privileges, 0, nullptr, nullptr);
    }
    const DWORD error = GetLastError();
    CloseHandle(token);
    return ok && error == ERROR_SUCCESS;
}

bool ReadPing() {
    AcDemoRuntimeReply reply{};
    DWORD attributes = 0;
    const DWORD bytes = GetFirmwareEnvironmentVariableExW(
        ACDEMO_RUNTIME_VARIABLE,
        ACDEMO_RUNTIME_GUID_STR,
        &reply,
        static_cast<DWORD>(sizeof(reply)),
        &attributes);
    return bytes == sizeof(reply) &&
        reply.Magic == ACDEMO_RUNTIME_MAGIC &&
        reply.Version == ACDEMO_RUNTIME_VERSION;
}

bool SubmitIo(const AcDemoIoRequest& request, AcDemoIoReply* reply) {
    *reply = {};
    constexpr DWORD kWriteAttributes = 0x7;
    if (!SetFirmwareEnvironmentVariableExW(
            ACDEMO_RUNTIME_IO_VARIABLE,
            ACDEMO_RUNTIME_GUID_STR,
            const_cast<AcDemoIoRequest*>(&request),
            static_cast<DWORD>(sizeof(request)),
            kWriteAttributes)) {
        std::printf("SetFirmwareEnvironmentVariableExW failed: error %lu\n",
                    GetLastError());
        return false;
    }

    DWORD attributes = 0;
    const DWORD bytes = GetFirmwareEnvironmentVariableExW(
        ACDEMO_RUNTIME_VARIABLE,
        ACDEMO_RUNTIME_GUID_STR,
        reply,
        static_cast<DWORD>(sizeof(*reply)),
        &attributes);
    if (bytes != sizeof(*reply)) {
        std::printf("GetFirmwareEnvironmentVariableExW failed: error %lu, %lu bytes\n",
                    GetLastError(), bytes);
        return false;
    }
    const bool valid =
        reply->Magic == ACDEMO_RUNTIME_IO_REPLY_MAGIC &&
        reply->Version == ACDEMO_RUNTIME_IO_VERSION &&
        reply->Operation == request.Operation &&
        reply->Size == request.Size &&
        reply->Address == request.Address;
    if (!valid) {
        std::printf("unexpected runtime IO reply\n");
    }
    return valid;
}

bool RunIo(
    uint32_t operation,
    uint64_t address,
    uint32_t size,
    const void* writeData,
    uint32_t pid,
    const KernelApi* api,
    AcDemoIoReply* reply) {
    AcDemoIoRequest request{};
    request.Magic = ACDEMO_RUNTIME_IO_REQUEST_MAGIC;
    request.Version = ACDEMO_RUNTIME_IO_VERSION;
    request.Operation = operation;
    request.Size = size;
    request.Address = address;
    request.Pid = pid;
    if (api) {
        request.PsLookupProcessByProcessId = api->psLookupProcessByProcessId;
        request.MmCopyVirtualMemory = api->mmCopyVirtualMemory;
        request.ObDereferenceObject = api->obDereferenceObject;
        request.PsGetCurrentProcess = api->psGetCurrentProcess;
    }
    if (writeData) std::memcpy(request.Data, writeData, size);
    return SubmitIo(request, reply);
}

bool ReadKernel(uint64_t address, void* output, size_t size) {
    auto* out = static_cast<uint8_t*>(output);
    while (size > 0) {
        const uint32_t chunk = static_cast<uint32_t>(
            size < ACDEMO_RUNTIME_IO_MAX ? size : ACDEMO_RUNTIME_IO_MAX);
        AcDemoIoReply reply{};
        if (!RunIo(
                AcDemoIoReadVirtual, address, chunk,
                nullptr, 0, nullptr, &reply) ||
            reply.Status != 0) {
            return false;
        }
        std::memcpy(out, reply.Data, chunk);
        out += chunk;
        address += chunk;
        size -= chunk;
    }
    return true;
}

bool ReadProcess(
    uint32_t pid,
    uint64_t address,
    void* output,
    uint32_t size,
    const KernelApi& api) {
    auto* out = static_cast<uint8_t*>(output);
    uint32_t remaining = size;
    while (remaining > 0) {
        const uint32_t chunk = remaining < ACDEMO_RUNTIME_IO_MAX
            ? remaining : ACDEMO_RUNTIME_IO_MAX;
        AcDemoIoReply reply{};
        if (!RunIo(
                AcDemoIoReadProcess, address, chunk,
                nullptr, pid, &api, &reply) ||
            reply.Status != 0 || reply.Copied != chunk) {
            return false;
        }
        std::memcpy(out, reply.Data, chunk);
        out += chunk;
        address += chunk;
        remaining -= chunk;
    }
    return true;
}

bool WriteProcess(
    uint32_t pid,
    uint64_t address,
    const void* input,
    uint32_t size,
    const KernelApi& api) {
    const auto* in = static_cast<const uint8_t*>(input);
    uint32_t remaining = size;
    while (remaining > 0) {
        const uint32_t chunk = remaining < ACDEMO_RUNTIME_IO_MAX
            ? remaining : ACDEMO_RUNTIME_IO_MAX;
        AcDemoIoReply reply{};
        if (!RunIo(
                AcDemoIoWriteProcess, address, chunk,
                in, pid, &api, &reply) ||
            reply.Status != 0 || reply.Copied != chunk) {
            return false;
        }
        in += chunk;
        address += chunk;
        remaining -= chunk;
    }
    return true;
}

template <typename T>
T Load(const uint8_t* bytes, size_t offset) {
    T value{};
    std::memcpy(&value, bytes + offset, sizeof(value));
    return value;
}

bool ResolveKernelApi(KernelApi* api) {
    DWORD needed = 0;
    if (!EnumDeviceDrivers(nullptr, 0, &needed) || needed == 0) {
        return false;
    }
    std::vector<LPVOID> drivers(needed / sizeof(LPVOID));
    if (!EnumDeviceDrivers(
            drivers.data(),
            static_cast<DWORD>(drivers.size() * sizeof(LPVOID)),
            &needed)) {
        return false;
    }

    for (size_t i = 0; i < needed / sizeof(LPVOID); i++) {
        wchar_t name[260] = {};
        if (!GetDeviceDriverBaseNameW(
                drivers[i], name,
                static_cast<DWORD>(sizeof(name) / sizeof(name[0])))) {
            continue;
        }
        if (_wcsicmp(name, L"ntoskrnl.exe") == 0) {
            api->ntoskrnlBase = reinterpret_cast<uint64_t>(drivers[i]);
            break;
        }
    }
    if (!api->ntoskrnlBase) return false;

    IMAGE_DOS_HEADER dos{};
    if (!ReadKernel(api->ntoskrnlBase, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }

    uint8_t nt[0x108] = {};
    if (!ReadKernel(
            api->ntoskrnlBase + static_cast<uint32_t>(dos.e_lfanew),
            nt, sizeof(nt)) ||
        Load<uint32_t>(nt, 0) != IMAGE_NT_SIGNATURE) {
        return false;
    }
    constexpr uint32_t kOptionalHeader = 24;
    if (Load<uint16_t>(nt, kOptionalHeader) !=
        IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    const uint32_t exportRva =
        Load<uint32_t>(nt, kOptionalHeader + 112);
    if (!exportRva) return false;

    IMAGE_EXPORT_DIRECTORY directory{};
    if (!ReadKernel(
            api->ntoskrnlBase + exportRva,
            &directory, sizeof(directory)) ||
        !directory.NumberOfNames || !directory.NumberOfFunctions) {
        return false;
    }

    std::vector<uint32_t> nameRvas(directory.NumberOfNames);
    std::vector<uint16_t> ordinals(directory.NumberOfNames);
    std::vector<uint32_t> functions(directory.NumberOfFunctions);
    if (!ReadKernel(
            api->ntoskrnlBase + directory.AddressOfNames,
            nameRvas.data(),
            nameRvas.size() * sizeof(uint32_t)) ||
        !ReadKernel(
            api->ntoskrnlBase + directory.AddressOfNameOrdinals,
            ordinals.data(),
            ordinals.size() * sizeof(uint16_t)) ||
        !ReadKernel(
            api->ntoskrnlBase + directory.AddressOfFunctions,
            functions.data(),
            functions.size() * sizeof(uint32_t))) {
        return false;
    }

    uint32_t minRva = UINT32_MAX;
    uint32_t maxRva = 0;
    for (uint32_t rva : nameRvas) {
        minRva = std::min(minRva, rva);
        maxRva = std::max(maxRva, rva);
    }
    const uint64_t stringSpan =
        static_cast<uint64_t>(maxRva - minRva) + 256;
    if (stringSpan > 1024 * 1024) return false;
    std::vector<uint8_t> strings(static_cast<size_t>(stringSpan));
    if (!ReadKernel(
            api->ntoskrnlBase + minRva,
            strings.data(), strings.size())) {
        return false;
    }

    const char* wanted[] = {
        "PsLookupProcessByProcessId",
        "MmCopyVirtualMemory",
        "ObDereferenceObject",
        "PsGetCurrentProcess",
    };
    uint64_t resolved[4] = {};
    for (size_t i = 0; i < nameRvas.size(); i++) {
        const uint32_t rva = nameRvas[i];
        if (rva < minRva) continue;
        const size_t offset = rva - minRva;
        if (offset >= strings.size()) continue;
        const char* name =
            reinterpret_cast<const char*>(strings.data() + offset);
        size_t length = 0;
        const size_t maxLength = strings.size() - offset;
        while (length < maxLength && name[length] != 0) length++;
        if (length == maxLength) continue;
        for (int target = 0; target < 4; target++) {
            if (resolved[target] == 0 &&
                std::strcmp(name, wanted[target]) == 0) {
                const uint16_t ordinal = ordinals[i];
                if (ordinal < functions.size() &&
                    functions[ordinal] != 0) {
                    resolved[target] =
                        api->ntoskrnlBase + functions[ordinal];
                }
            }
        }
    }

    api->psLookupProcessByProcessId = resolved[0];
    api->mmCopyVirtualMemory = resolved[1];
    api->obDereferenceObject = resolved[2];
    api->psGetCurrentProcess = resolved[3];
    return api->Ready();
}

DWORD FindPid(const wchar_t* name) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    DWORD pid = 0;
    for (BOOL ok = Process32FirstW(snapshot, &entry);
         ok;
         ok = Process32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szExeFile, name) == 0) {
            pid = entry.th32ProcessID;
            break;
        }
    }
    CloseHandle(snapshot);
    return pid;
}

ACCESS_MASK GrantedAccess(HANDLE handle) {
    PUBLIC_OBJECT_BASIC_INFORMATION info{};
    if (!NT_SUCCESS(NtQueryObject(
            handle, ObjectBasicInformation, &info, sizeof(info), nullptr))) {
        return 0;
    }
    return info.GrantedAccess;
}

bool IsWritablePrivate(const MEMORY_BASIC_INFORMATION& mbi) {
    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) return false;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    const DWORD protect = mbi.Protect & 0xFF;
    return protect == PAGE_READWRITE ||
        protect == PAGE_WRITECOPY ||
        protect == PAGE_EXECUTE_READWRITE ||
        protect == PAGE_EXECUTE_WRITECOPY;
}

bool ReadDword(
    uint32_t pid,
    uint64_t address,
    int32_t* value,
    const KernelApi& api) {
    return ReadProcess(pid, address, value, sizeof(*value), api);
}

void FindCandidates(
    uint32_t pid,
    HANDLE process,
    int32_t wanted,
    const KernelApi& api,
    std::vector<Candidate>* candidates) {
    candidates->clear();
    const ULONGLONG start = GetTickCount64();
    size_t regions = 0;
    size_t bytes = 0;
    std::vector<uint8_t> buffer(ACDEMO_RUNTIME_IO_MAX);

    MEMORY_BASIC_INFORMATION mbi{};
    for (uintptr_t address = 0;;) {
        if (!VirtualQueryEx(
                process, reinterpret_cast<LPCVOID>(address),
                &mbi, sizeof(mbi))) {
            break;
        }
        address = reinterpret_cast<uintptr_t>(mbi.BaseAddress) +
            mbi.RegionSize;
        if (!IsWritablePrivate(mbi)) continue;

        regions++;
        size_t bigOffset = 0;
        while (bigOffset < mbi.RegionSize) {
            const size_t bigChunk = std::min<size_t>(
                mbi.RegionSize - bigOffset, 64 * 1024);
            size_t offset = 0;
            while (offset < bigChunk) {
                const uint32_t chunk = static_cast<uint32_t>(
                    std::min<size_t>(
                        bigChunk - offset, ACDEMO_RUNTIME_IO_MAX));
                const uint64_t target =
                    reinterpret_cast<uint64_t>(mbi.BaseAddress) +
                    bigOffset + offset;
                if (ReadProcess(
                        pid, target, buffer.data(), chunk, api)) {
                    for (uint32_t i = 0;
                         i + sizeof(int32_t) <= chunk;
                         i += sizeof(int32_t)) {
                        int32_t value = 0;
                        std::memcpy(
                            &value, buffer.data() + i, sizeof(value));
                        if (value == wanted) {
                            candidates->push_back({target + i, value});
                        }
                    }
                }
                offset += chunk;
            }
            bytes += bigChunk;
            bigOffset += bigChunk;
        }
    }

    std::printf(
        "first %d       : scanned %zu regions (%.1f MB) in %llu ms -> %zu candidates\n",
        wanted, regions, bytes / 1024.0 / 1024.0,
        GetTickCount64() - start, candidates->size());
}

void NextDamage(
    uint32_t pid,
    const KernelApi& api,
    std::vector<Candidate>* candidates) {
    std::vector<Candidate> kept;
    kept.reserve(candidates->size());
    for (const Candidate& candidate : *candidates) {
        int32_t now = 0;
        if (!ReadDword(pid, candidate.address, &now, api)) continue;
        const int32_t delta = candidate.last - now;
        if (delta > 0 && delta % 7 == 0) {
            kept.push_back({candidate.address, now});
        }
    }
    std::printf("next HP drop  : %zu -> %zu candidates\n",
                candidates->size(), kept.size());
    candidates->swap(kept);
}

bool LooksLikePlayer(
    uint32_t pid,
    uint64_t hpAddress,
    const KernelApi& api) {
    if (hpAddress < 16) return false;
    uint8_t bytes[0x1C] = {};
    if (!ReadProcess(
            pid, hpAddress - 0x10, bytes, sizeof(bytes), api)) {
        return false;
    }
    if (std::memcmp(bytes, "player1", 7) != 0 || bytes[7] != 0) {
        return false;
    }
    int32_t hp = 0;
    int32_t ammo = 0;
    int32_t score = 0;
    std::memcpy(&hp, bytes + 0x10, sizeof(hp));
    std::memcpy(&ammo, bytes + 0x14, sizeof(ammo));
    std::memcpy(&score, bytes + 0x18, sizeof(score));
    return hp >= -1000000 && hp <= 1000000 &&
        ammo >= 0 && ammo <= 30 && score >= 0;
}

bool WriteDword(
    uint32_t pid,
    uint64_t address,
    int32_t value,
    const KernelApi& api) {
    return WriteProcess(pid, address, &value, sizeof(value), api);
}

int RunAuto(uint32_t pid, HANDLE process, const KernelApi& api) {
    std::vector<Candidate> candidates;
    FindCandidates(pid, process, 100, api, &candidates);
    if (candidates.empty()) {
        std::printf("verdict       : Player::hp candidate not found\n");
        return 2;
    }

    std::vector<Candidate> players;
    for (const Candidate& candidate : candidates) {
        if (LooksLikePlayer(pid, candidate.address, api)) {
            players.push_back(candidate);
        }
    }
    std::printf(
        "Player layout : %zu candidate(s) matched name=\"player1\", hp=%d, ammo, score\n",
        players.size(), 100);
    candidates.swap(players);

    if (candidates.empty()) {
        std::printf("verdict       : Player struct not found in writable private memory\n");
        return 2;
    }

    for (int round = 0; round < 7 && candidates.size() > 1; round++) {
        std::printf("waiting for the next enemy shot...\n");
        Sleep(3300);
        NextDamage(pid, api, &candidates);
        if (candidates.empty()) break;
    }

    if (candidates.size() > 1) {
        std::printf(
            "verdict       : multiple Player structs matched (%zu candidates)\n",
            candidates.size());
        return 2;
    }

    const Candidate target = candidates[0];
    int32_t after = 0;
    if (!WriteDword(pid, target.address, 9999, api) ||
        !ReadDword(pid, target.address, &after, api) ||
        after != 9999) {
        std::printf(
            "verdict       : bootkit write failed (readback %d)\n", after);
        return 2;
    }

    std::printf(
        "Player::hp    : 0x%016llX  %d -> %d\n",
        static_cast<unsigned long long>(target.address),
        target.last, after);
    std::printf(
        "verdict       : bootkit rewrote the game without VM_READ / VM_WRITE\n");
    return 0;
}

}

int wmain(int argc, wchar_t** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (!EnablePrivilege(SE_SYSTEM_ENVIRONMENT_NAME) ||
        !EnablePrivilege(SE_DEBUG_NAME)) {
        std::printf("required privileges are not available. run as administrator.\n");
        return 1;
    }
    if (!ReadPing()) {
        std::printf("bootkit runtime hook is not active. boot through bootkit.efi first.\n");
        return 2;
    }

    const wchar_t* gameName =
        argc >= 2 && _wcsicmp(argv[1], L"--auto") != 0
            ? argv[1] : L"game.exe";

    KernelApi api{};
    if (!ResolveKernelApi(&api)) {
        std::printf("failed to resolve ntoskrnl exports through the bootkit runtime hook\n");
        return 2;
    }

    std::printf("=== AcDemo UEFI bootkit for %ls ===\n", gameName);
    std::printf("ntoskrnl      : 0x%016llX\n",
                static_cast<unsigned long long>(api.ntoskrnlBase));
    std::printf("PsLookup      : 0x%016llX\n",
                static_cast<unsigned long long>(
                    api.psLookupProcessByProcessId));
    std::printf("MmCopy        : 0x%016llX\n",
                static_cast<unsigned long long>(
                    api.mmCopyVirtualMemory));
    std::printf("ObDeref       : 0x%016llX\n",
                static_cast<unsigned long long>(
                    api.obDereferenceObject));
    std::printf("PsCurrent     : 0x%016llX\n",
                static_cast<unsigned long long>(
                    api.psGetCurrentProcess));

    DWORD pid = 0;
    for (int attempt = 0; attempt < 50 && pid == 0; attempt++) {
        pid = FindPid(gameName);
        if (pid == 0) Sleep(100);
    }
    if (!pid) {
        std::printf("process not found: %ls\n", gameName);
        return 2;
    }

    const ACCESS_MASK want = PROCESS_QUERY_INFORMATION;
    HANDLE process = OpenProcess(want, FALSE, pid);
    if (!process) {
        std::printf("OpenProcess(%lu) failed: error %lu\n",
                    pid, GetLastError());
        return 2;
    }
    std::printf("target        : %ls pid=%lu\n", gameName, pid);
    std::printf("OpenProcess   : requested 0x%08lX, granted 0x%08lX\n",
                want, GrantedAccess(process));

    const int result = RunAuto(pid, process, api);
    CloseHandle(process);
    return result;
}
