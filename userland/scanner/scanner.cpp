// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "ntdll.lib")

namespace {

struct Candidate {
    uintptr_t address;
    int32_t   last;
};

struct SyscallCount {
    size_t query = 0;
    size_t read = 0;
    size_t readFailed = 0;
    size_t write = 0;
    DWORD  lastError = 0;
    void Print() const {
        std::printf("  syscalls: NtQueryVirtualMemory x%zu, NtReadVirtualMemory x%zu (failed %zu",
                    query, read, readFailed);
        if (readFailed) std::printf(", last error %lu", lastError);
        std::printf("), NtWriteVirtualMemory x%zu\n", write);
    }
};

HANDLE                 g_process = nullptr;
std::vector<Candidate> g_candidates;

DWORD FindPid(const std::wstring& arg) {
    if (!arg.empty() && iswdigit(arg[0])) return std::wcstoul(arg.c_str(), nullptr, 10);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{sizeof(pe)};
    DWORD pid = 0;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (_wcsicmp(pe.szExeFile, arg.c_str()) == 0) { pid = pe.th32ProcessID; break; }
    }
    CloseHandle(snap);
    return pid;
}

ACCESS_MASK GrantedAccess(HANDLE h) {
    PUBLIC_OBJECT_BASIC_INFORMATION info{};
    if (!NT_SUCCESS(NtQueryObject(h, ObjectBasicInformation, &info, sizeof(info), nullptr))) return 0;
    return info.GrantedAccess;
}

bool IsWritable(DWORD protect) {
    if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    return (protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

bool ReadInt(uintptr_t address, int32_t* value, SyscallCount& sc) {
    SIZE_T got = 0;
    sc.read++;
    if (!ReadProcessMemory(g_process, reinterpret_cast<LPCVOID>(address), value, sizeof(*value), &got) ||
        got != sizeof(*value)) {
        sc.readFailed++;
        sc.lastError = GetLastError();
        return false;
    }
    return true;
}

void FirstScan(int32_t value) {
    SyscallCount sc;
    size_t regions = 0, bytes = 0;
    std::vector<uint8_t> buffer;
    g_candidates.clear();
    const ULONGLONG start = GetTickCount64();

    MEMORY_BASIC_INFORMATION mbi;
    for (uintptr_t address = 0;; address = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize) {
        sc.query++;
        if (VirtualQueryEx(g_process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) break;
        if (mbi.State != MEM_COMMIT || !IsWritable(mbi.Protect)) continue;

        buffer.resize(mbi.RegionSize);
        SIZE_T got = 0;
        sc.read++;
        if (!ReadProcessMemory(g_process, mbi.BaseAddress, buffer.data(), mbi.RegionSize, &got) && got == 0) {
            sc.readFailed++;
            sc.lastError = GetLastError();
            continue;
        }
        regions++;
        bytes += got;

        for (size_t off = 0; off + sizeof(int32_t) <= got; off += sizeof(int32_t)) {
            int32_t v;
            std::memcpy(&v, buffer.data() + off, sizeof(v));
            if (v == value) g_candidates.push_back({reinterpret_cast<uintptr_t>(mbi.BaseAddress) + off, v});
        }
    }

    std::printf("  scanned %zu regions (%.1f MB) in %llu ms -> %zu candidates\n", regions,
                bytes / 1024.0 / 1024.0, GetTickCount64() - start, g_candidates.size());
    sc.Print();
}

void NextScan(const std::string& arg) {
    enum class Mode { Exact, Dec, Inc, Same, Changed } mode = Mode::Exact;
    int32_t value = 0;
    if (arg == "dec") mode = Mode::Dec;
    else if (arg == "inc") mode = Mode::Inc;
    else if (arg == "same") mode = Mode::Same;
    else if (arg == "changed") mode = Mode::Changed;
    else value = std::stoi(arg);

    SyscallCount sc;
    std::vector<Candidate> kept;
    for (const Candidate& c : g_candidates) {
        int32_t now;
        if (!ReadInt(c.address, &now, sc)) continue;
        bool keep = false;
        switch (mode) {
        case Mode::Exact:   keep = now == value; break;
        case Mode::Dec:     keep = now < c.last; break;
        case Mode::Inc:     keep = now > c.last; break;
        case Mode::Same:    keep = now == c.last; break;
        case Mode::Changed: keep = now != c.last; break;
        }
        if (keep) kept.push_back({c.address, now});
    }
    std::printf("  %zu -> %zu candidates\n", g_candidates.size(), kept.size());
    g_candidates.swap(kept);
    sc.Print();
}

void List() {
    SyscallCount sc;
    for (size_t i = 0; i < g_candidates.size() && i < 20; i++) {
        int32_t now = 0;
        bool ok = ReadInt(g_candidates[i].address, &now, sc);
        std::printf("  [%zu] 0x%016llX = %s%d\n", i, static_cast<unsigned long long>(g_candidates[i].address),
                    ok ? "" : "(read failed) ", now);
    }
    if (g_candidates.size() > 20) std::printf("  ... and %zu more\n", g_candidates.size() - 20);
}

void WriteTo(size_t index, int32_t value, SyscallCount& sc) {
    SIZE_T written = 0;
    sc.write++;
    const uintptr_t address = g_candidates[index].address;
    if (WriteProcessMemory(g_process, reinterpret_cast<LPVOID>(address), &value, sizeof(value), &written)) {
        std::printf("  wrote %d to [%zu] 0x%016llX\n", value, index, static_cast<unsigned long long>(address));
    } else {
        std::printf("  write to [%zu] failed: error %lu\n", index, GetLastError());
    }
}

}

int wmain(int argc, wchar_t** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc < 2) {
        std::printf("usage: scanner.exe <pid | name.exe>\n");
        return 1;
    }
    const DWORD pid = FindPid(argv[1]);
    if (pid == 0) {
        std::printf("process not found: %ls\n", argv[1]);
        return 1;
    }

    const ACCESS_MASK want = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
    g_process = OpenProcess(want, FALSE, pid);
    if (!g_process) {
        std::printf("OpenProcess(%lu) failed: error %lu\n", pid, GetLastError());
        return 1;
    }
    std::printf("OpenProcess(pid %lu): requested 0x%08lX, granted 0x%08lX\n", pid, want, GrantedAccess(g_process));
    std::printf("commands: first <n> | next <n|dec|inc|same|changed> | list | write [i] <n> | quit\n");

    std::string line;
    while (std::printf("> "), std::getline(std::cin, line)) {
        std::istringstream in(line);
        std::string cmd, a, b;
        in >> cmd >> a >> b;
        try {
            if (cmd == "first" && !a.empty()) {
                FirstScan(std::stoi(a));
            } else if (cmd == "next" && !a.empty()) {
                NextScan(a);
            } else if (cmd == "list") {
                List();
            } else if (cmd == "write" && !a.empty()) {
                SyscallCount sc;
                if (!b.empty()) {
                    const size_t i = std::stoul(a);
                    if (i < g_candidates.size()) WriteTo(i, std::stoi(b), sc);
                    else std::printf("  no candidate [%zu]\n", i);
                } else if (g_candidates.empty() || g_candidates.size() > 10) {
                    std::printf("  narrow it down to 10 or fewer candidates first (now %zu)\n", g_candidates.size());
                } else {
                    for (size_t i = 0; i < g_candidates.size(); i++) WriteTo(i, std::stoi(a), sc);
                }
                sc.Print();
            } else if (cmd == "quit" || cmd == "exit") {
                break;
            } else if (!cmd.empty()) {
                std::printf("  unknown command\n");
            }
        } catch (const std::exception&) {
            std::printf("  bad number\n");
        }
    }
    CloseHandle(g_process);
    return 0;
}
