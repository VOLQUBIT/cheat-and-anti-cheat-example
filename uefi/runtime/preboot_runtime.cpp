// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include "../include/efi_min.h"
#include "../include/runtime_demo.h"
#include "runtime_install.h"

#include <intrin.h>
#include <stddef.h>
#include <stdint.h>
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

void Print(const CHAR16* s) {
    gST->ConOut->OutputString(gST->ConOut, s);
}

void PrintHex(uint64_t value) {
    CHAR16 buffer[19] = L"0x";
    for (int i = 0; i < 16; i++) {
        const int nibble = static_cast<int>((value >> ((15 - i) * 4)) & 0xF);
        buffer[2 + i] = static_cast<CHAR16>(
            nibble < 10 ? L'0' + nibble : L'A' + nibble - 10);
    }
    buffer[18] = 0;
    Print(buffer);
}

void PrintDec(uint64_t value) {
    CHAR16 buffer[21];
    int i = 20;
    buffer[i] = 0;
    do {
        buffer[--i] = static_cast<CHAR16>(L'0' + value % 10);
        value /= 10;
    } while (value);
    Print(buffer + i);
}

UINTN StrLen(const CHAR16* text) {
    UINTN length = 0;
    while (text[length]) length++;
    return length;
}

UINTN DevicePathSize(const EFI_DEVICE_PATH_PROTOCOL* path) {
    const auto* start = reinterpret_cast<const uint8_t*>(path);
    const auto* current = start;
    for (;;) {
        const auto* node =
            reinterpret_cast<const EFI_DEVICE_PATH_PROTOCOL*>(current);
        if (node->Type == END_DEVICE_PATH_TYPE &&
            node->SubType == END_ENTIRE_DEVICE_PATH) {
            break;
        }
        current += node->Length[0] | (node->Length[1] << 8);
    }
    return static_cast<UINTN>(current - start);
}

EFI_STATUS ChainloadWindows(
    EFI_HANDLE imageHandle,
    const EFI_LOADED_IMAGE_PROTOCOL* self) {
    EFI_BOOT_SERVICES* boot = gST->BootServices;
    EFI_DEVICE_PATH_PROTOCOL* devicePath = nullptr;
    EFI_STATUS status = boot->HandleProtocol(
        self->DeviceHandle, &EFI_DEVICE_PATH_PROTOCOL_GUID,
        reinterpret_cast<void**>(&devicePath));
    if (EFI_ERROR(status)) return status;

    static const CHAR16 kWindowsPath[] =
        L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi";
    const UINTN prefix = DevicePathSize(devicePath);
    const UINTN fileNode = sizeof(EFI_DEVICE_PATH_PROTOCOL) +
        (StrLen(kWindowsPath) + 1) * sizeof(CHAR16);
    uint8_t* path = nullptr;
    status = boot->AllocatePool(
        EfiLoaderData,
        prefix + fileNode + sizeof(EFI_DEVICE_PATH_PROTOCOL),
        reinterpret_cast<void**>(&path));
    if (EFI_ERROR(status)) return status;

    memcpy(path, devicePath, prefix);
    auto* file = reinterpret_cast<EFI_DEVICE_PATH_PROTOCOL*>(path + prefix);
    file->Type = MEDIA_DEVICE_PATH;
    file->SubType = MEDIA_FILEPATH_DP;
    file->Length[0] = static_cast<uint8_t>(fileNode & 0xFF);
    file->Length[1] = static_cast<uint8_t>(fileNode >> 8);
    memcpy(file + 1, kWindowsPath, sizeof(kWindowsPath));
    auto* end = reinterpret_cast<EFI_DEVICE_PATH_PROTOCOL*>(
        path + prefix + fileNode);
    end->Type = END_DEVICE_PATH_TYPE;
    end->SubType = END_ENTIRE_DEVICE_PATH;
    end->Length[0] = sizeof(EFI_DEVICE_PATH_PROTOCOL);
    end->Length[1] = 0;

    EFI_HANDLE windows = nullptr;
    status = boot->LoadImage(
        0, imageHandle, path, nullptr, 0, &windows);
    boot->FreePool(path);
    if (EFI_ERROR(status)) return status;
    Print(L"  chainloading   : \\EFI\\Microsoft\\Boot\\bootmgfw.efi\r\n\r\n");
    boot->Stall(3 * 1000 * 1000);
    return boot->StartImage(windows, nullptr, nullptr);
}

}

extern "C" EFI_STATUS EfiMain(
    EFI_HANDLE imageHandle,
    EFI_SYSTEM_TABLE* systemTable) {
    gST = systemTable;
    gST->ConOut->ClearScreen(gST->ConOut);
    Print(L"=== AcDemo preboot-runtime.efi (UEFI Runtime Services hook) ===\r\n");
    Print(L"  runs before Windows; installs GetVariable / SetVariable hooks.\r\n\r\n");

    EFI_LOADED_IMAGE_PROTOCOL* self = nullptr;
    EFI_STATUS status = gST->BootServices->HandleProtocol(
        imageHandle, &EFI_LOADED_IMAGE_PROTOCOL_GUID,
        reinterpret_cast<void**>(&self));
    if (EFI_ERROR(status) || !self) return status;

    AcDemoRuntimeHookInfo info{};
    status = AcDemoInstallRuntimeHook(gST, &info);
    if (EFI_ERROR(status)) {
        Print(L"  runtime hook   : FAILED ");
        PrintHex(status);
        Print(L"\r\n");
        gST->BootServices->Stall(5 * 1000 * 1000);
        return status;
    }

    Print(L"  runtime hook   : installed\r\n");
    Print(L"    hook code    : ");
    PrintHex(info.CodePage);
    Print(L" (");
    PrintDec(info.BlobSize);
    Print(L" bytes copied)\r\n");
    Print(L"    state        : ");
    PrintHex(info.StatePage);
    Print(L"\r\n");
    Print(L"    original     : ");
    PrintHex(info.OriginalGetVariable);
    Print(L" (GetVariable)\r\n");
    Print(L"    set hook     : ");
    PrintHex(info.SetVariableEntry);
    Print(L"\r\n");
    Print(L"    original     : ");
    PrintHex(info.OriginalSetVariable);
    Print(L" (SetVariable)\r\n");
    Print(L"    notify       : ");
    PrintHex(info.NotifyEntry);
    Print(L" (virtual address change)\r\n");
    Print(L"    demo GUID    : ");
    Print(ACDEMO_RUNTIME_GUID_STR);
    Print(L"\r\n\r\n");

    status = ChainloadWindows(imageHandle, self);
    Print(L"  chainload failed: ");
    PrintHex(status);
    Print(L"\r\n");
    gST->BootServices->Stall(5 * 1000 * 1000);
    return status;
}
