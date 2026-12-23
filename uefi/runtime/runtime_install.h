// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#pragma once

#include "../include/efi_min.h"

struct AcDemoRuntimeHookInfo {
    EFI_PHYSICAL_ADDRESS CodePage;
    EFI_PHYSICAL_ADDRESS StatePage;
    UINTN                BlobSize;
    uint64_t             OriginalGetVariable;
    uint64_t             OriginalSetVariable;
    uint64_t             SetVariableEntry;
    uint64_t             NotifyEntry;
};

EFI_STATUS AcDemoInstallRuntimeHook(
    EFI_SYSTEM_TABLE* systemTable,
    AcDemoRuntimeHookInfo* info);
