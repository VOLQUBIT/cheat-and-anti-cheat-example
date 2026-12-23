// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#pragma once

#define ACDEMO_TRACE_VARIABLE     L"AcDemoPreBoot"
#define ACDEMO_TRACE_GUID_STRING  L"{7F3C2A10-4B1E-4C8D-9A61-2D5E8B0C4F17}"
#define ACDEMO_TRACE_GUID_INIT    {0x7F3C2A10, 0x4B1E, 0x4C8D, {0x9A, 0x61, 0x2D, 0x5E, 0x8B, 0x0C, 0x4F, 0x17}}

struct AcDemoPrebootTrace {
    wchar_t            Magic[8];
    unsigned short     Year;
    unsigned char      Month, Day, Hour, Minute, Second;
    unsigned char      SecureBoot;
    unsigned long long ImageBase;
    unsigned long long ImageSize;
};
