// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#pragma once

#define AC_DEVICE_NAME  L"\\Device\\AcDemo"
#define AC_SYMLINK_NAME L"\\DosDevices\\AcDemo"
#define AC_USER_PATH    L"\\\\.\\AcDemo"

#define IOCTL_AC_SET_TARGET CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AC_GET_EVENTS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AC_GET_RUNTIME_SCRATCH CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AC_GET_POSTURE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_AC_GET_MODULE_INFO CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

struct AC_SET_TARGET {
    unsigned long Pid;
};

struct AC_RUNTIME_SCRATCH {
    unsigned long long Address;
    unsigned long long Value;
};

enum AC_POSTURE_FLAGS : unsigned long long {
    AcPostureSecureBoot          = 1ull << 0,
    AcPostureSecureBootCapable   = 1ull << 1,
    AcPostureDseEnabled          = 1ull << 2,
    AcPostureTestSigning         = 1ull << 3,
    AcPostureCodeIntegrityDebug  = 1ull << 4,
    AcPostureKernelDebugger      = 1ull << 5,
    AcPostureVbsRunning          = 1ull << 6,
    AcPostureHvciEnabled         = 1ull << 7,
    AcPostureHvciStrict          = 1ull << 8,
    AcPostureFirmwarePageProtect = 1ull << 9,
    AcPostureDmaProtectionAvail  = 1ull << 10,
    AcPostureDmaProtectionInUse  = 1ull << 11,
    AcPostureDmaGuardPolicy      = 1ull << 12,
};

enum AC_POSTURE_QUERY : unsigned long {
    AcQuerySecureBoot      = 1ul << 0,
    AcQueryCodeIntegrity   = 1ul << 1,
    AcQueryKernelDebugger  = 1ul << 2,
    AcQueryIsolatedUser    = 1ul << 3,
    AcQueryDmaProtection   = 1ul << 4,
    AcQueryDmaGuard        = 1ul << 5,
    AcQueryModules         = 1ul << 6,
};

struct AC_POSTURE {
    unsigned long long Flags;
    unsigned long      CodeIntegrityOptions;
    unsigned long      QueryStatus;
    unsigned long      Reserved;
    unsigned long      ModuleCount;
    unsigned long      Reserved2;
    unsigned char      ModuleInventorySha256[32];
};

struct AC_MODULE_INFO {
    unsigned long      Index;
    unsigned long      ImageSize;
    unsigned long      FileNameOffset;
    unsigned long      Reserved;
    unsigned long long ImageBase;
    char               FullPathName[256];
};

enum AC_OP : unsigned long {
    AcOpCreate    = 0,
    AcOpDuplicate = 1,
};

struct AC_EVENT {
    unsigned long long Seq;
    long long          Time;
    unsigned long      CallerPid;
    unsigned long      CallerTid;
    unsigned long      TargetPid;
    unsigned long      Operation;
    unsigned long      DesiredAccess;
    unsigned long      GrantedAccess;
    unsigned long long UserRip;
    char               CallerName[16];
};
