// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#pragma once

#include <stdint.h>

#define ACDEMO_RUNTIME_VARIABLE   L"AcDemoRuntimePing"
#define ACDEMO_RUNTIME_GUID_STR   L"{B6E7C4A2-91D3-4F58-8E27-5C4A1D9F0B63}"
#define ACDEMO_RUNTIME_GUID_INIT \
    {0xB6E7C4A2, 0x91D3, 0x4F58, {0x8E, 0x27, 0x5C, 0x4A, 0x1D, 0x9F, 0x0B, 0x63}}

constexpr uint32_t ACDEMO_RUNTIME_MAGIC   = 0x54524341u;
constexpr uint32_t ACDEMO_RUNTIME_VERSION = 1u;

struct AcDemoRuntimeReply {
    uint32_t Magic;
    uint32_t Version;
};

static_assert(sizeof(AcDemoRuntimeReply) == 8, "unexpected runtime reply layout");

#define ACDEMO_RUNTIME_IO_VARIABLE L"AcDemoKernelIo"

constexpr uint32_t ACDEMO_RUNTIME_IO_REQUEST_MAGIC = 0x444D4341u;
constexpr uint32_t ACDEMO_RUNTIME_IO_REPLY_MAGIC   = 0x50524341u;
constexpr uint32_t ACDEMO_RUNTIME_IO_VERSION       = 1u;
constexpr uint32_t ACDEMO_RUNTIME_IO_MAX           = 1024u;

enum AcDemoIoOperation : uint32_t {
    AcDemoIoReadVirtual   = 1u,
    AcDemoIoWriteVirtual  = 2u,
    AcDemoIoReadProcess   = 3u,
    AcDemoIoWriteProcess  = 4u,
};

struct AcDemoIoRequest {
    uint32_t Magic;
    uint32_t Version;
    uint32_t Operation;
    uint32_t Size;
    uint64_t Address;
    uint32_t Pid;
    uint32_t Reserved;
    uint64_t PsLookupProcessByProcessId;
    uint64_t MmCopyVirtualMemory;
    uint64_t ObDereferenceObject;
    uint64_t PsGetCurrentProcess;
    uint8_t  Data[ACDEMO_RUNTIME_IO_MAX];
};

struct AcDemoIoReply {
    uint32_t Magic;
    uint32_t Version;
    uint32_t Operation;
    uint32_t Size;
    uint64_t Address;
    uint64_t Status;
    uint32_t Pid;
    uint32_t Copied;
    uint8_t  Data[ACDEMO_RUNTIME_IO_MAX];
};

static_assert(sizeof(AcDemoIoRequest) == 1088, "unexpected runtime IO request layout");
static_assert(sizeof(AcDemoIoReply) == 1064, "unexpected runtime IO reply layout");
