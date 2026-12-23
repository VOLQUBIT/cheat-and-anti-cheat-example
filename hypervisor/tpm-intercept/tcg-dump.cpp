// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include <windows.h>
#include <tbs.h>

#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "tbs.lib")

namespace {
bool GetLog(UINT32 type, std::vector<uint8_t>& log, TBS_RESULT& error) {
    size_t capacity = 1024 * 1024;
    for (int attempt = 0; attempt < 4; ++attempt, capacity *= 2) {
        log.resize(capacity);
        UINT32 length = static_cast<UINT32>(capacity);
        error = Tbsi_Get_TCG_Log_Ex(type, log.data(), &length);
        if (error == TBS_SUCCESS) {
            log.resize(length);
            return true;
        }
    }
    log.clear();
    return false;
}

bool WriteAllBytes(const std::wstring& path, const std::vector<uint8_t>& data) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                              nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, data.data(),
                              static_cast<DWORD>(data.size()), &written,
                              nullptr) &&
                    written == data.size();
    CloseHandle(file);
    return ok;
}
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        std::printf("usage: tcg-dump <output-path>\n");
        return 2;
    }
    const std::wstring base = argv[1];
    std::vector<uint8_t> srtm;
    TBS_RESULT srtmStatus = TBS_SUCCESS;
    if (!GetLog(TBS_TCGLOG_SRTM_CURRENT, srtm, srtmStatus)) {
        std::printf("SRTM log failed: 0x%08X\n", srtmStatus);
        return 1;
    }
    if (!WriteAllBytes(base, srtm)) {
        std::printf("cannot write SRTM log\n");
        return 1;
    }
    std::printf("srtm_bytes=%zu\n", srtm.size());

    std::vector<uint8_t> srtmBoot;
    TBS_RESULT srtmBootStatus = TBS_SUCCESS;
    if (GetLog(TBS_TCGLOG_SRTM_BOOT, srtmBoot, srtmBootStatus)) {
        if (!WriteAllBytes(base + L".boot", srtmBoot)) {
            std::printf("cannot write SRTM boot log\n");
            return 1;
        }
        std::printf("srtm_boot_bytes=%zu\n", srtmBoot.size());
    } else {
        std::printf("srtm_boot_status=0x%08X\n", srtmBootStatus);
    }

    std::vector<uint8_t> drtm;
    TBS_RESULT drtmStatus = TBS_SUCCESS;
    if (GetLog(TBS_TCGLOG_DRTM_CURRENT, drtm, drtmStatus)) {
        if (!WriteAllBytes(base + L".drtm", drtm)) {
            std::printf("cannot write DRTM log\n");
            return 1;
        }
        std::printf("drtm_bytes=%zu\n", drtm.size());
    } else {
        std::printf("drtm_status=0x%08X\n", drtmStatus);
    }

    std::vector<uint8_t> drtmBoot;
    TBS_RESULT drtmBootStatus = TBS_SUCCESS;
    if (GetLog(TBS_TCGLOG_DRTM_BOOT, drtmBoot, drtmBootStatus)) {
        if (!WriteAllBytes(base + L".drtmboot", drtmBoot)) {
            std::printf("cannot write DRTM boot log\n");
            return 1;
        }
        std::printf("drtm_boot_bytes=%zu\n", drtmBoot.size());
    } else {
        std::printf("drtm_boot_status=0x%08X\n", drtmBootStatus);
    }
    return 0;
}
