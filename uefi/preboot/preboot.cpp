// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include "../include/efi_min.h"
#include "../include/preboot_trace.h"

#include <intrin.h>
#include <string.h>
extern "C" {
#pragma function(memset)
void* memset(void* dst, int value, size_t size) {
    __stosb(static_cast<unsigned char*>(dst), static_cast<unsigned char>(value), size);
    return dst;
}
#pragma function(memcpy)
void* memcpy(void* dst, const void* src, size_t size) {
    __movsb(static_cast<unsigned char*>(dst), static_cast<const unsigned char*>(src), size);
    return dst;
}
}

namespace {

EFI_SYSTEM_TABLE* gST;

void Print(const CHAR16* s) { gST->ConOut->OutputString(gST->ConOut, s); }

void PrintHex(uint64_t v) {
    CHAR16 buf[19] = L"0x";
    for (int i = 0; i < 16; i++) {
        const int nibble = (v >> ((15 - i) * 4)) & 0xF;
        buf[2 + i] = static_cast<CHAR16>(nibble < 10 ? L'0' + nibble : L'A' + nibble - 10);
    }
    buf[18] = 0;
    Print(buf);
}

void PrintDec(uint64_t v) {
    CHAR16 buf[21];
    int i = 20;
    buf[i] = 0;
    do { buf[--i] = static_cast<CHAR16>(L'0' + v % 10); v /= 10; } while (v);
    Print(buf + i);
}

UINTN StrLen(const CHAR16* s) {
    UINTN n = 0;
    while (s[n]) n++;
    return n;
}

UINTN DevicePathSize(const EFI_DEVICE_PATH_PROTOCOL* dp) {
    const auto start = reinterpret_cast<const uint8_t*>(dp);
    auto p = start;
    for (;;) {
        auto node = reinterpret_cast<const EFI_DEVICE_PATH_PROTOCOL*>(p);
        if (node->Type == END_DEVICE_PATH_TYPE && node->SubType == END_ENTIRE_DEVICE_PATH) break;
        p += node->Length[0] | (node->Length[1] << 8);
    }
    return static_cast<UINTN>(p - start);
}

uint8_t ReadSecureBoot() {
    uint8_t value = 0;
    UINTN size = sizeof(value);
    uint32_t attributes = 0;
    if (EFI_ERROR(gST->RuntimeServices->GetVariable(L"SecureBoot", &EFI_GLOBAL_VARIABLE_GUID, &attributes, &size, &value)))
        return 0xFF;
    return value;
}

void LeaveTrace(const EFI_LOADED_IMAGE_PROTOCOL* self, uint8_t secureBoot) {
    AcDemoPrebootTrace trace{};
    const CHAR16 magic[] = L"ACDEMO";
    for (int i = 0; magic[i]; i++) trace.Magic[i] = magic[i];
    EFI_TIME now{};
    if (!EFI_ERROR(gST->RuntimeServices->GetTime(&now, nullptr))) {
        trace.Year = now.Year;
        trace.Month = now.Month;
        trace.Day = now.Day;
        trace.Hour = now.Hour;
        trace.Minute = now.Minute;
        trace.Second = now.Second;
    }
    trace.SecureBoot = secureBoot;
    trace.ImageBase = reinterpret_cast<uint64_t>(self->ImageBase);
    trace.ImageSize = self->ImageSize;

    static constexpr EFI_GUID kTraceGuid = ACDEMO_TRACE_GUID_INIT;
    const EFI_STATUS status = gST->RuntimeServices->SetVariable(
        ACDEMO_TRACE_VARIABLE, &kTraceGuid, EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
        sizeof(trace), &trace);
    Print(L"  trace variable : ");
    Print(EFI_ERROR(status) ? L"failed\r\n" : L"AcDemoPreBoot written (volatile, runtime access)\r\n");
}

EFI_STATUS ChainloadWindows(EFI_HANDLE imageHandle, const EFI_LOADED_IMAGE_PROTOCOL* self) {
    EFI_BOOT_SERVICES* bs = gST->BootServices;
    EFI_DEVICE_PATH_PROTOCOL* deviceDp = nullptr;
    EFI_STATUS status = bs->HandleProtocol(self->DeviceHandle, &EFI_DEVICE_PATH_PROTOCOL_GUID,
                                           reinterpret_cast<void**>(&deviceDp));
    if (EFI_ERROR(status)) return status;

    static const CHAR16 kPath[] = L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi";
    const UINTN prefix = DevicePathSize(deviceDp);
    const UINTN fileNode = sizeof(EFI_DEVICE_PATH_PROTOCOL) + (StrLen(kPath) + 1) * sizeof(CHAR16);
    uint8_t* dp = nullptr;
    status = bs->AllocatePool(EfiLoaderData, prefix + fileNode + sizeof(EFI_DEVICE_PATH_PROTOCOL),
                              reinterpret_cast<void**>(&dp));
    if (EFI_ERROR(status)) return status;

    memcpy(dp, deviceDp, prefix);
    auto file = reinterpret_cast<EFI_DEVICE_PATH_PROTOCOL*>(dp + prefix);
    file->Type = MEDIA_DEVICE_PATH;
    file->SubType = MEDIA_FILEPATH_DP;
    file->Length[0] = static_cast<uint8_t>(fileNode & 0xFF);
    file->Length[1] = static_cast<uint8_t>(fileNode >> 8);
    memcpy(file + 1, kPath, sizeof(kPath));
    auto end = reinterpret_cast<EFI_DEVICE_PATH_PROTOCOL*>(dp + prefix + fileNode);
    end->Type = END_DEVICE_PATH_TYPE;
    end->SubType = END_ENTIRE_DEVICE_PATH;
    end->Length[0] = sizeof(EFI_DEVICE_PATH_PROTOCOL);
    end->Length[1] = 0;

    EFI_HANDLE windows = nullptr;
    status = bs->LoadImage(0, imageHandle, dp, nullptr, 0, &windows);
    bs->FreePool(dp);
    if (EFI_ERROR(status)) return status;
    Print(L"  chainloading   : \\EFI\\Microsoft\\Boot\\bootmgfw.efi\r\n\r\n");
    bs->Stall(3 * 1000 * 1000);
    return bs->StartImage(windows, nullptr, nullptr);
}

}

extern "C" EFI_STATUS EfiMain(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE* systemTable) {
    gST = systemTable;
    gST->ConOut->ClearScreen(gST->ConOut);
    Print(L"=== AcDemo preboot.efi (UEFI application) ===\r\n");
    Print(L"  this code runs BEFORE Windows and any kernel anti-cheat.\r\n\r\n");
    Print(L"  firmware       : ");
    Print(gST->FirmwareVendor);
    Print(L"\r\n");

    EFI_LOADED_IMAGE_PROTOCOL* self = nullptr;
    gST->BootServices->HandleProtocol(imageHandle, &EFI_LOADED_IMAGE_PROTOCOL_GUID, reinterpret_cast<void**>(&self));
    Print(L"  image base     : ");
    PrintHex(reinterpret_cast<uint64_t>(self->ImageBase));
    Print(L" (");
    PrintDec(self->ImageSize);
    Print(L" bytes)\r\n");

    const uint8_t secureBoot = ReadSecureBoot();
    Print(L"  SecureBoot     : ");
    Print(secureBoot == 1 ? L"1 (on)\r\n" : secureBoot == 0 ? L"0 (off)\r\n" : L"not supported\r\n");

    LeaveTrace(self, secureBoot);

    const EFI_STATUS status = ChainloadWindows(imageHandle, self);
    Print(L"  chainload failed: ");
    PrintHex(status);
    Print(L"\r\n");
    gST->BootServices->Stall(5 * 1000 * 1000);
    return status;
}
