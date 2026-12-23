// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include <ntifs.h>
#include <bcrypt.h>
#include <wdmsec.h>
#include "../include/acdemo.h"

#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ 0x0010
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020
#endif

extern "C" NTKERNELAPI PUCHAR PsGetProcessImageFileName(PEPROCESS Process);
extern "C" DRIVER_INITIALIZE DriverEntry;
extern "C" NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG SystemInformationClass, PVOID SystemInformation,
    ULONG SystemInformationLength, PULONG ReturnLength);

static_assert(sizeof(KTRAP_FRAME) == 0x190, "unexpected KTRAP_FRAME size");
static_assert(FIELD_OFFSET(KTRAP_FRAME, Rip) == 0x168, "unexpected KTRAP_FRAME layout");

namespace {

constexpr ULONG       kRingSize  = 256;
constexpr ACCESS_MASK kStripMask = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION;

constexpr ULONG kSystemKernelDebuggerInformation    = 35;
constexpr ULONG kSystemModuleInformation            = 11;
constexpr ULONG kSystemCodeIntegrityInformation     = 103;
constexpr ULONG kSystemSecureBootInformation        = 145;
constexpr ULONG kSystemIsolatedUserModeInformation  = 165;
constexpr ULONG kSystemVsmProtectionInformation     = 169;
constexpr ULONG kSystemDmaGuardPolicyInformation    = 202;

struct AcSystemCodeIntegrityInformation {
    ULONG Length;
    ULONG CodeIntegrityOptions;
};

struct AcSystemKernelDebuggerInformation {
    BOOLEAN KernelDebuggerEnabled;
    BOOLEAN KernelDebuggerNotPresent;
};

struct AcSystemSecureBootInformation {
    BOOLEAN SecureBootEnabled;
    BOOLEAN SecureBootCapable;
};

struct AcSystemIsolatedUserModeInformation {
    UCHAR Raw[16];
};

struct AcSystemVsmProtectionInformation {
    BOOLEAN DmaProtectionsAvailable;
    BOOLEAN DmaProtectionsInUse;
    BOOLEAN HardwareMbecAvailable;
    BOOLEAN ApicVirtualizationAvailable;
};

struct AcSystemDmaGuardPolicyInformation {
    BOOLEAN DmaGuardPolicyEnabled;
};

struct AcRtlProcessModuleInformation {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
};

struct AcRtlProcessModules {
    ULONG NumberOfModules;
    AcRtlProcessModuleInformation Modules[1];
};

static_assert(FIELD_OFFSET(AcRtlProcessModuleInformation, FullPathName) == 40,
              "unexpected RTL_PROCESS_MODULE_INFORMATION layout");

constexpr GUID kEfiGlobalVariableGuid =
    {0x8be4df61, 0x93ca, 0x11d2, {0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}};

constexpr GUID kAcDemoClassGuid = {0x6c1b3f0e, 0x5a4d, 0x4f7e, {0x9b, 0x2a, 0x3e, 0x7d, 0x41, 0xc8, 0x90, 0x15}};

PDEVICE_OBJECT g_device;
PVOID          g_obHandle;
KSPIN_LOCK     g_lock;
PVOID volatile g_target;

NTSTATUS ComputeModuleSummary(AC_POSTURE* posture);

AC_EVENT g_ring[kRingSize];
ULONG64  g_nextSeq;
ULONG64  g_readSeq;

volatile ULONG64 g_runtimeScratch = 0x1122334455667788ull;

void PushEvent(const AC_EVENT& ev) {
    KIRQL irql;
    KeAcquireSpinLock(&g_lock, &irql);
    AC_EVENT& slot = g_ring[g_nextSeq % kRingSize];
    slot = ev;
    slot.Seq = g_nextSeq++;
    if (g_nextSeq - g_readSeq > kRingSize) g_readSeq = g_nextSeq - kRingSize;
    KeReleaseSpinLock(&g_lock, irql);
}

ULONG PopEvents(AC_EVENT* out, ULONG max) {
    ULONG n = 0;
    KIRQL irql;
    KeAcquireSpinLock(&g_lock, &irql);
    while (n < max && g_readSeq < g_nextSeq) {
        out[n++] = g_ring[g_readSeq % kRingSize];
        g_readSeq++;
    }
    KeReleaseSpinLock(&g_lock, irql);
    return n;
}

AC_POSTURE QueryPosture() {
    AC_POSTURE posture{};

    AcSystemCodeIntegrityInformation ci{sizeof(ci), 0};
    NTSTATUS status = ZwQuerySystemInformation(
        kSystemCodeIntegrityInformation, &ci, sizeof(ci), nullptr);
    if (NT_SUCCESS(status) && ci.Length >= sizeof(ci)) {
        posture.CodeIntegrityOptions = ci.CodeIntegrityOptions;
        const ULONG options = ci.CodeIntegrityOptions;
        if (options & 0x00000001) posture.Flags |= AcPostureDseEnabled;
        if (options & 0x00000002) posture.Flags |= AcPostureTestSigning;
        if (options & 0x00000080) posture.Flags |= AcPostureCodeIntegrityDebug;
        if (options & 0x00000400) posture.Flags |= AcPostureHvciEnabled;
        if (options & 0x00001000) posture.Flags |= AcPostureHvciStrict;
    } else {
        posture.QueryStatus |= AcQueryCodeIntegrity;
    }

    AcSystemKernelDebuggerInformation debugger{};
    status = ZwQuerySystemInformation(
        kSystemKernelDebuggerInformation, &debugger, sizeof(debugger), nullptr);
    if (NT_SUCCESS(status)) {
        if (debugger.KernelDebuggerEnabled && !debugger.KernelDebuggerNotPresent) {
            posture.Flags |= AcPostureKernelDebugger;
        }
    } else {
        posture.QueryStatus |= AcQueryKernelDebugger;
    }

    AcSystemSecureBootInformation secureBoot{};
    status = ZwQuerySystemInformation(
        kSystemSecureBootInformation, &secureBoot, sizeof(secureBoot), nullptr);
    if (NT_SUCCESS(status)) {
        if (secureBoot.SecureBootEnabled) posture.Flags |= AcPostureSecureBoot;
        if (secureBoot.SecureBootCapable) posture.Flags |= AcPostureSecureBootCapable;
    } else {
        UNICODE_STRING variableName = RTL_CONSTANT_STRING(L"SecureBoot");
        GUID vendorGuid = kEfiGlobalVariableGuid;
        UCHAR value = 0;
        ULONG valueLength = sizeof(value);
        ULONG attributes = 0;
        status = ExGetFirmwareEnvironmentVariable(
            &variableName, &vendorGuid, &value, &valueLength, &attributes);
        if (NT_SUCCESS(status) && valueLength >= sizeof(value)) {
            if (value) posture.Flags |= AcPostureSecureBoot;
            posture.Flags |= AcPostureSecureBootCapable;
        } else {
            posture.QueryStatus |= AcQuerySecureBoot;
        }
    }

    AcSystemIsolatedUserModeInformation isolated{};
    status = ZwQuerySystemInformation(
        kSystemIsolatedUserModeInformation, &isolated, sizeof(isolated), nullptr);
    if (NT_SUCCESS(status)) {
        if (isolated.Raw[0] & 0x01) posture.Flags |= AcPostureVbsRunning;
        if (isolated.Raw[0] & 0x02) posture.Flags |= AcPostureHvciEnabled;
        if (isolated.Raw[0] & 0x04) posture.Flags |= AcPostureHvciStrict;
        if (isolated.Raw[0] & 0x10) posture.Flags |= AcPostureFirmwarePageProtect;
    } else {
        posture.QueryStatus |= AcQueryIsolatedUser;
    }

    AcSystemVsmProtectionInformation dma{};
    status = ZwQuerySystemInformation(
        kSystemVsmProtectionInformation, &dma, sizeof(dma), nullptr);
    if (NT_SUCCESS(status)) {
        if (dma.DmaProtectionsAvailable) posture.Flags |= AcPostureDmaProtectionAvail;
        if (dma.DmaProtectionsInUse) posture.Flags |= AcPostureDmaProtectionInUse;
    } else {
        posture.QueryStatus |= AcQueryDmaProtection;
    }

    AcSystemDmaGuardPolicyInformation guard{};
    status = ZwQuerySystemInformation(
        kSystemDmaGuardPolicyInformation, &guard, sizeof(guard), nullptr);
    if (NT_SUCCESS(status)) {
        if (guard.DmaGuardPolicyEnabled) posture.Flags |= AcPostureDmaGuardPolicy;
    } else {
        posture.QueryStatus |= AcQueryDmaGuard;
    }

    status = ComputeModuleSummary(&posture);
    if (!NT_SUCCESS(status)) posture.QueryStatus |= AcQueryModules;

    return posture;
}

bool RequiredKernelPostureSatisfied(const AC_POSTURE& posture) {
    const auto required =
        AcPostureSecureBoot | AcPostureDseEnabled | AcPostureVbsRunning |
        AcPostureHvciEnabled | AcPostureDmaProtectionInUse;
    const auto forbidden =
        AcPostureTestSigning | AcPostureCodeIntegrityDebug | AcPostureKernelDebugger;
    return posture.QueryStatus == 0 &&
           (posture.Flags & required) == required &&
           (posture.Flags & forbidden) == 0;
}

NTSTATUS ComputeModuleSummary(AC_POSTURE* posture) {
    ULONG needed = 0;
    NTSTATUS status = ZwQuerySystemInformation(
        kSystemModuleInformation, nullptr, 0, &needed);
    if (status != STATUS_INFO_LENGTH_MISMATCH || needed < sizeof(ULONG)) return status;

    auto modules = static_cast<AcRtlProcessModules*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, needed, 'AMod'));
    if (!modules) return STATUS_INSUFFICIENT_RESOURCES;

    status = ZwQuerySystemInformation(
        kSystemModuleInformation, modules, needed, &needed);
    if (!NT_SUCCESS(status)) {
        ExFreePool(modules);
        return status;
    }

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    PUCHAR object = nullptr;
    ULONG objectLength = 0;
    ULONG resultLength = 0;

    status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!NT_SUCCESS(status)) goto done;
    status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                               reinterpret_cast<PUCHAR>(&objectLength),
                               sizeof(objectLength), &resultLength, 0);
    if (!NT_SUCCESS(status)) goto done;
    object = static_cast<PUCHAR>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, objectLength, 'AMod'));
    if (!object) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto done;
    }
    status = BCryptCreateHash(algorithm, &hash, object, objectLength, nullptr, 0, 0);
    if (!NT_SUCCESS(status)) goto done;

    for (ULONG index = 0; index < modules->NumberOfModules; index++) {
        const auto& module = modules->Modules[index];
        USHORT pathLength = 0;
        while (pathLength < sizeof(module.FullPathName) && module.FullPathName[pathLength]) {
            pathLength++;
        }
        ULONGLONG base = reinterpret_cast<ULONG_PTR>(module.ImageBase);
        ULONG size = module.ImageSize;
        status = BCryptHashData(hash, reinterpret_cast<PUCHAR>(&pathLength),
                                sizeof(pathLength), 0);
        if (!NT_SUCCESS(status)) goto done;
        if (pathLength) {
            status = BCryptHashData(hash, const_cast<PUCHAR>(module.FullPathName),
                                    pathLength, 0);
            if (!NT_SUCCESS(status)) goto done;
        }
        status = BCryptHashData(hash, reinterpret_cast<PUCHAR>(&base), sizeof(base), 0);
        if (!NT_SUCCESS(status)) goto done;
        status = BCryptHashData(hash, reinterpret_cast<PUCHAR>(&size), sizeof(size), 0);
        if (!NT_SUCCESS(status)) goto done;
    }
    status = BCryptFinishHash(hash, posture->ModuleInventorySha256,
                              sizeof(posture->ModuleInventorySha256), 0);
    if (NT_SUCCESS(status)) posture->ModuleCount = modules->NumberOfModules;

done:
    if (hash) BCryptDestroyHash(hash);
    if (object) ExFreePool(object);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    ExFreePool(modules);
    return status;
}

NTSTATUS QueryModuleInfo(ULONG index, AC_MODULE_INFO* output) {
    ULONG needed = 0;
    NTSTATUS status = ZwQuerySystemInformation(
        kSystemModuleInformation, nullptr, 0, &needed);
    if (status != STATUS_INFO_LENGTH_MISMATCH || needed < sizeof(ULONG)) return status;

    auto modules = static_cast<AcRtlProcessModules*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, needed, 'AMod'));
    if (!modules) return STATUS_INSUFFICIENT_RESOURCES;

    status = ZwQuerySystemInformation(
        kSystemModuleInformation, modules, needed, &needed);
    if (NT_SUCCESS(status) && index >= modules->NumberOfModules) status = STATUS_NOT_FOUND;

    if (NT_SUCCESS(status)) {
        const auto& source = modules->Modules[index];
        RtlZeroMemory(output, sizeof(*output));
        output->Index = index;
        output->ImageSize = source.ImageSize;
        output->FileNameOffset = source.OffsetToFileName;
        output->ImageBase = reinterpret_cast<unsigned long long>(source.ImageBase);
        RtlCopyMemory(output->FullPathName, source.FullPathName, sizeof(output->FullPathName) - 1);
        output->FullPathName[sizeof(output->FullPathName) - 1] = '\0';
    }

    ExFreePool(modules);
    return status;
}

ULONG64 CurrentUserRip() {
    if (ExGetPreviousMode() != UserMode) return 0;
    auto trap = reinterpret_cast<PKTRAP_FRAME>(IoGetInitialStack()) - 1;
    if ((trap->SegCs & 3) != 3) return 0;
    return trap->Rip;
}

OB_PREOP_CALLBACK_STATUS PreProcessHandle(PVOID, POB_PRE_OPERATION_INFORMATION info) {
    if (info->KernelHandle) return OB_PREOP_SUCCESS;
    if (info->Object != g_target) return OB_PREOP_SUCCESS;
    PEPROCESS caller = PsGetCurrentProcess();
    if (caller == info->Object) return OB_PREOP_SUCCESS;

    ACCESS_MASK* desired = (info->Operation == OB_OPERATION_HANDLE_CREATE)
                               ? &info->Parameters->CreateHandleInformation.DesiredAccess
                               : &info->Parameters->DuplicateHandleInformation.DesiredAccess;

    AC_EVENT ev{};
    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);
    ev.Time          = now.QuadPart;
    ev.CallerPid     = HandleToULong(PsGetCurrentProcessId());
    ev.CallerTid     = HandleToULong(PsGetCurrentThreadId());
    ev.TargetPid     = HandleToULong(PsGetProcessId(static_cast<PEPROCESS>(info->Object)));
    ev.Operation     = (info->Operation == OB_OPERATION_HANDLE_CREATE) ? AcOpCreate : AcOpDuplicate;
    ev.DesiredAccess = *desired;
    ev.UserRip       = CurrentUserRip();
    RtlCopyMemory(ev.CallerName, PsGetProcessImageFileName(caller), sizeof(ev.CallerName) - 1);

    *desired &= ~kStripMask;
    ev.GrantedAccess = *desired;

    PushEvent(ev);
    return OB_PREOP_SUCCESS;
}

NTSTATUS SetTarget(const AC_SET_TARGET& req) {
    if (req.Pid != 0) {
        const AC_POSTURE posture = QueryPosture();
        if (!RequiredKernelPostureSatisfied(posture)) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                       "acdrv: strict policy rejected flags=0x%llx query=0x%lx ci=0x%lx\n",
                       posture.Flags, posture.QueryStatus, posture.CodeIntegrityOptions);
            return STATUS_ACCESS_DENIED;
        }
    }

    PEPROCESS process = nullptr;
    if (req.Pid != 0) {
        NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(req.Pid), &process);
        if (!NT_SUCCESS(status)) return status;
    }
    KIRQL irql;
    KeAcquireSpinLock(&g_lock, &irql);
    PVOID old = g_target;
    g_target  = process;
    g_readSeq = g_nextSeq;
    KeReleaseSpinLock(&g_lock, irql);
    if (old) ObDereferenceObject(old);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "acdrv: target pid=%lu (strict handle protection)\n", req.Pid);
    return STATUS_SUCCESS;
}

NTSTATUS DispatchCreateClose(PDEVICE_OBJECT, PIRP irp) {
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DispatchIoctl(PDEVICE_OBJECT, PIRP irp) {
    auto& p = IoGetCurrentIrpStackLocation(irp)->Parameters.DeviceIoControl;
    PVOID buffer = irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    switch (p.IoControlCode) {
    case IOCTL_AC_SET_TARGET:
        status = (p.InputBufferLength < sizeof(AC_SET_TARGET))
                     ? STATUS_BUFFER_TOO_SMALL
                     : SetTarget(*static_cast<AC_SET_TARGET*>(buffer));
        break;
    case IOCTL_AC_GET_EVENTS:
        info = PopEvents(static_cast<AC_EVENT*>(buffer), p.OutputBufferLength / sizeof(AC_EVENT)) * sizeof(AC_EVENT);
        status = STATUS_SUCCESS;
        break;
    case IOCTL_AC_GET_RUNTIME_SCRATCH:
    {
        if (p.OutputBufferLength < sizeof(AC_RUNTIME_SCRATCH)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        auto out = static_cast<AC_RUNTIME_SCRATCH*>(buffer);
        out->Address = reinterpret_cast<ULONG64>(&g_runtimeScratch);
        out->Value = g_runtimeScratch;
        info = sizeof(*out);
        status = STATUS_SUCCESS;
        break;
    }
    case IOCTL_AC_GET_POSTURE:
    {
        if (p.OutputBufferLength < sizeof(AC_POSTURE)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        *static_cast<AC_POSTURE*>(buffer) = QueryPosture();
        info = sizeof(AC_POSTURE);
        status = STATUS_SUCCESS;
        break;
    }
    case IOCTL_AC_GET_MODULE_INFO:
    {
        if (p.InputBufferLength < sizeof(ULONG) ||
            p.OutputBufferLength < sizeof(AC_MODULE_INFO)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        const ULONG index = *static_cast<ULONG*>(buffer);
        status = QueryModuleInfo(index, static_cast<AC_MODULE_INFO*>(buffer));
        if (NT_SUCCESS(status)) info = sizeof(AC_MODULE_INFO);
        break;
    }
    }
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

void Cleanup() {
    if (g_obHandle) {
        ObUnRegisterCallbacks(g_obHandle);
        g_obHandle = nullptr;
    }
    if (g_device) {
        UNICODE_STRING link = RTL_CONSTANT_STRING(AC_SYMLINK_NAME);
        IoDeleteSymbolicLink(&link);
        IoDeleteDevice(g_device);
        g_device = nullptr;
    }
    if (PVOID old = InterlockedExchangePointer(&g_target, nullptr)) ObDereferenceObject(old);
}

void DriverUnload(PDRIVER_OBJECT) {
    Cleanup();
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "acdrv: unloaded\n");
}

}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING) {
    KeInitializeSpinLock(&g_lock);

    UNICODE_STRING name = RTL_CONSTANT_STRING(AC_DEVICE_NAME);
    NTSTATUS status = IoCreateDeviceSecure(driver, 0, &name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE,
                                           &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &kAcDemoClassGuid, &g_device);
    if (!NT_SUCCESS(status)) return status;

    UNICODE_STRING link = RTL_CONSTANT_STRING(AC_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_device);
        g_device = nullptr;
        return status;
    }

    driver->MajorFunction[IRP_MJ_CREATE]         = DispatchCreateClose;
    driver->MajorFunction[IRP_MJ_CLOSE]          = DispatchCreateClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;
    driver->DriverUnload                         = DriverUnload;

    OB_OPERATION_REGISTRATION op{};
    op.ObjectType   = PsProcessType;
    op.Operations   = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    op.PreOperation = PreProcessHandle;

    OB_CALLBACK_REGISTRATION reg{};
    reg.Version                    = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 1;
    RtlInitUnicodeString(&reg.Altitude, L"321000.4242");
    reg.OperationRegistration = &op;

    status = ObRegisterCallbacks(&reg, &g_obHandle);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "acdrv: ObRegisterCallbacks failed 0x%08X\n", status);
        Cleanup();
        return status;
    }
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "acdrv: loaded\n");
    return STATUS_SUCCESS;
}
