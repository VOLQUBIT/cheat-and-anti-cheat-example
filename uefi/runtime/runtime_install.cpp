// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include "runtime_install.h"

#include "../include/runtime_demo.h"

#include <stddef.h>
#include <stdint.h>

extern "C" {
void* memset(void* dst, int value, size_t size);
void* memcpy(void* dst, const void* src, size_t size);

extern uint8_t RuntimeHookBlobStart[];
extern uint8_t RuntimeHookBlobEnd[];
extern uint8_t RuntimeHookGetVariableTarget[];
extern uint8_t RuntimeHookGetVariableStateTarget[];
extern uint8_t RuntimeHookSetVariable[];
extern uint8_t RuntimeHookSetVariableTarget[];
extern uint8_t RuntimeHookSetVariableStateTarget[];
extern uint8_t RuntimeVirtualNotify[];
}

namespace {

constexpr UINTN kPageSize = 4096;

struct AcDemoRuntimeState {
    uint64_t OriginalGetVariable;
    uint64_t ConvertPointer;
    uint64_t GetVariableTargetSlot;
    uint64_t OriginalSetVariable;
    uint64_t SetVariableTargetSlot;
    uint64_t StateSelf;
    uint32_t PendingIo;
    uint32_t IoOperation;
    uint32_t IoSize;
    uint32_t Reserved;
    uint64_t IoAddress;
    uint64_t GetVariableStateSlot;
    uint64_t SetVariableStateSlot;
    uint32_t IoPid;
    uint32_t IoCopied;
    uint64_t PsLookupProcessByProcessId;
    uint64_t MmCopyVirtualMemory;
    uint64_t ObDereferenceObject;
    uint64_t PsGetCurrentProcess;
    uint8_t  IoData[ACDEMO_RUNTIME_IO_MAX];
};

static_assert(sizeof(AcDemoRuntimeState) == 0x480, "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, OriginalGetVariable) == 0x00,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, ConvertPointer) == 0x08,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, GetVariableTargetSlot) == 0x10,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, OriginalSetVariable) == 0x18,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, SetVariableTargetSlot) == 0x20,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, StateSelf) == 0x28,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, PendingIo) == 0x30,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, IoOperation) == 0x34,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, IoSize) == 0x38,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, IoAddress) == 0x40,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, GetVariableStateSlot) == 0x48,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, SetVariableStateSlot) == 0x50,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, IoPid) == 0x58,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, IoCopied) == 0x5C,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, PsLookupProcessByProcessId) == 0x60,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, MmCopyVirtualMemory) == 0x68,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, ObDereferenceObject) == 0x70,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, PsGetCurrentProcess) == 0x78,
              "runtime state layout mismatch");
static_assert(offsetof(AcDemoRuntimeState, IoData) == 0x80,
              "runtime state layout mismatch");

template <typename T>
T* PhysicalPointer(EFI_PHYSICAL_ADDRESS address) {
    return reinterpret_cast<T*>(static_cast<UINTN>(address));
}

}

EFI_STATUS AcDemoInstallRuntimeHook(
    EFI_SYSTEM_TABLE* systemTable,
    AcDemoRuntimeHookInfo* info) {
    if (!systemTable || !info) return EFI_INVALID_PARAMETER;
    *info = {};

    EFI_BOOT_SERVICES* boot = systemTable->BootServices;
    EFI_RUNTIME_SERVICES* runtime = systemTable->RuntimeServices;
    if (!boot || !runtime || !runtime->GetVariable || !runtime->SetVariable ||
        !runtime->ConvertPointer) {
        return EFI_UNSUPPORTED;
    }

    const size_t blobSize = static_cast<size_t>(
        RuntimeHookBlobEnd - RuntimeHookBlobStart);
    const uintptr_t getTargetOffset = static_cast<uintptr_t>(
        RuntimeHookGetVariableTarget - RuntimeHookBlobStart);
    const uintptr_t getStateOffset = static_cast<uintptr_t>(
        RuntimeHookGetVariableStateTarget - RuntimeHookBlobStart);
    const uintptr_t setEntryOffset = static_cast<uintptr_t>(
        RuntimeHookSetVariable - RuntimeHookBlobStart);
    const uintptr_t setTargetOffset = static_cast<uintptr_t>(
        RuntimeHookSetVariableTarget - RuntimeHookBlobStart);
    const uintptr_t setStateOffset = static_cast<uintptr_t>(
        RuntimeHookSetVariableStateTarget - RuntimeHookBlobStart);
    const uintptr_t notifyOffset = static_cast<uintptr_t>(
        RuntimeVirtualNotify - RuntimeHookBlobStart);

    if (blobSize > kPageSize ||
        getTargetOffset + sizeof(uint64_t) > blobSize ||
        getStateOffset + sizeof(uint64_t) > blobSize ||
        setEntryOffset >= blobSize ||
        setTargetOffset + sizeof(uint64_t) > blobSize ||
        setStateOffset + sizeof(uint64_t) > blobSize ||
        notifyOffset >= blobSize) {
        return EFI_INVALID_PARAMETER;
    }

    EFI_PHYSICAL_ADDRESS codePage = 0;
    EFI_PHYSICAL_ADDRESS statePage = 0;
    EFI_STATUS status = boot->AllocatePages(
        AllocateAnyPages, EfiRuntimeServicesCode, 1, &codePage);
    if (EFI_ERROR(status)) return status;
    status = boot->AllocatePages(
        AllocateAnyPages, EfiRuntimeServicesData, 1, &statePage);
    if (EFI_ERROR(status)) return status;

    memset(PhysicalPointer<void>(codePage), 0, kPageSize);
    memset(PhysicalPointer<void>(statePage), 0, kPageSize);
    memcpy(PhysicalPointer<void>(codePage), RuntimeHookBlobStart, blobSize);

    auto* state = PhysicalPointer<AcDemoRuntimeState>(statePage);
    state->OriginalGetVariable =
        reinterpret_cast<uint64_t>(runtime->GetVariable);
    state->ConvertPointer = reinterpret_cast<uint64_t>(runtime->ConvertPointer);
    state->GetVariableTargetSlot = codePage + getTargetOffset;
    state->OriginalSetVariable =
        reinterpret_cast<uint64_t>(runtime->SetVariable);
    state->SetVariableTargetSlot = codePage + setTargetOffset;
    state->StateSelf = statePage;
    state->GetVariableStateSlot = codePage + getStateOffset;
    state->SetVariableStateSlot = codePage + setStateOffset;

    *PhysicalPointer<uint64_t>(state->GetVariableTargetSlot) =
        state->OriginalGetVariable;
    *PhysicalPointer<uint64_t>(state->SetVariableTargetSlot) =
        state->OriginalSetVariable;
    *PhysicalPointer<uint64_t>(state->GetVariableStateSlot) = statePage;
    *PhysicalPointer<uint64_t>(state->SetVariableStateSlot) = statePage;

    EFI_EVENT event = nullptr;
    status = boot->CreateEvent(
        EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
        TPL_NOTIFY,
        PhysicalPointer<void>(codePage + notifyOffset),
        state,
        &event);
    if (EFI_ERROR(status)) return status;

    runtime->GetVariable = reinterpret_cast<EFI_GET_VARIABLE>(
        static_cast<UINTN>(codePage));
    runtime->SetVariable = reinterpret_cast<EFI_SET_VARIABLE>(
        static_cast<UINTN>(codePage + setEntryOffset));

    info->CodePage = codePage;
    info->StatePage = statePage;
    info->BlobSize = blobSize;
    info->OriginalGetVariable = state->OriginalGetVariable;
    info->OriginalSetVariable = state->OriginalSetVariable;
    info->SetVariableEntry = codePage + setEntryOffset;
    info->NotifyEntry = codePage + notifyOffset;
    return EFI_SUCCESS;
}
