// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#pragma once
#include <stdint.h>

using UINTN      = uint64_t;
using UINT32     = uint32_t;
using UINT16     = uint16_t;
using UINT8      = uint8_t;
using EFI_STATUS = uint64_t;
using EFI_HANDLE = void*;
using EFI_EVENT  = void*;
using EFI_PHYSICAL_ADDRESS = uint64_t;
using CHAR16     = wchar_t;
using BOOLEAN    = uint8_t;

struct EFI_GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};

constexpr EFI_STATUS EFI_SUCCESS            = 0;
constexpr EFI_STATUS EFI_ERROR_BIT          = 0x8000000000000000ull;
constexpr EFI_STATUS EFI_INVALID_PARAMETER  = EFI_ERROR_BIT | 2;
constexpr EFI_STATUS EFI_UNSUPPORTED        = EFI_ERROR_BIT | 3;
constexpr EFI_STATUS EFI_BUFFER_TOO_SMALL   = EFI_ERROR_BIT | 5;
constexpr EFI_STATUS EFI_OUT_OF_RESOURCES   = EFI_ERROR_BIT | 9;
constexpr EFI_STATUS EFI_NOT_FOUND          = EFI_ERROR_BIT | 14;
constexpr EFI_STATUS EFI_SECURITY_VIOLATION = EFI_ERROR_BIT | 26;
inline bool EFI_ERROR(EFI_STATUS s) { return (s & EFI_ERROR_BIT) != 0; }

constexpr uint32_t EFI_VARIABLE_NON_VOLATILE       = 0x1;
constexpr uint32_t EFI_VARIABLE_BOOTSERVICE_ACCESS = 0x2;
constexpr uint32_t EFI_VARIABLE_RUNTIME_ACCESS     = 0x4;

constexpr uint32_t EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE = 0x60000202u;
constexpr UINTN    TPL_NOTIFY                        = 16;
constexpr uint32_t AllocateAnyPages                  = 0;
constexpr uint32_t AllocateAddress                   = 2;
constexpr uint32_t EfiRuntimeServicesCode            = 5;
constexpr uint32_t EfiRuntimeServicesData            = 6;

struct EFI_TABLE_HEADER {
    uint64_t Signature;
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
};

struct EFI_TIME {
    uint16_t Year;
    uint8_t  Month, Day, Hour, Minute, Second, Pad1;
    uint32_t Nanosecond;
    int16_t  TimeZone;
    uint8_t  Daylight, Pad2;
};

struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
    EFI_STATUS (*Reset)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* self, BOOLEAN extendedVerification);
    EFI_STATUS (*OutputString)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* self, const CHAR16* string);
    void* TestString;
    void* QueryMode;
    void* SetMode;
    EFI_STATUS (*SetAttribute)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* self, UINTN attribute);
    EFI_STATUS (*ClearScreen)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* self);
    void* SetCursorPosition;
    void* EnableCursor;
    void* Mode;
};

struct EFI_BOOT_SERVICES {
    EFI_TABLE_HEADER Hdr;
    void* RaiseTPL;
    void* RestoreTPL;
    EFI_STATUS (*AllocatePages)(uint32_t type, uint32_t memoryType, UINTN pages,
                                EFI_PHYSICAL_ADDRESS* memory);
    void* FreePages;
    void* GetMemoryMap;
    EFI_STATUS (*AllocatePool)(uint32_t poolType, UINTN size, void** buffer);
    EFI_STATUS (*FreePool)(void* buffer);
    EFI_STATUS (*CreateEvent)(uint32_t type, UINTN notifyTpl, void* notifyFunction,
                              void* notifyContext, EFI_EVENT* event);
    void* SetTimer;
    void* WaitForEvent;
    void* SignalEvent;
    void* CloseEvent;
    void* CheckEvent;
    void* InstallProtocolInterface;
    void* ReinstallProtocolInterface;
    void* UninstallProtocolInterface;
    EFI_STATUS (*HandleProtocol)(EFI_HANDLE handle, const EFI_GUID* protocol, void** iface);
    void* Reserved;
    void* RegisterProtocolNotify;
    void* LocateHandle;
    void* LocateDevicePath;
    void* InstallConfigurationTable;
    EFI_STATUS (*LoadImage)(BOOLEAN bootPolicy, EFI_HANDLE parentImage, void* devicePath, void* sourceBuffer,
                            UINTN sourceSize, EFI_HANDLE* imageHandle);
    EFI_STATUS (*StartImage)(EFI_HANDLE imageHandle, UINTN* exitDataSize, CHAR16** exitData);
    void* Exit;
    void* UnloadImage;
    void* ExitBootServices;
    void* GetNextMonotonicCount;
    EFI_STATUS (*Stall)(UINTN microseconds);
    void* SetWatchdogTimer;
    void* ConnectController;
    void* DisconnectController;
    void* OpenProtocol;
    void* CloseProtocol;
    void* OpenProtocolInformation;
    void* ProtocolsPerHandle;
    void* LocateHandleBuffer;
    EFI_STATUS (*LocateProtocol)(const EFI_GUID* protocol, void* registration, void** interface);
};

using EFI_GET_VARIABLE = EFI_STATUS (*)(const CHAR16* name, const EFI_GUID* vendor,
                                        uint32_t* attributes, UINTN* dataSize,
                                        void* data);
using EFI_SET_VARIABLE = EFI_STATUS (*)(const CHAR16* name, const EFI_GUID* vendor,
                                        uint32_t attributes, UINTN dataSize,
                                        const void* data);

struct EFI_RUNTIME_SERVICES {
    EFI_TABLE_HEADER Hdr;
    EFI_STATUS (*GetTime)(EFI_TIME* time, void* capabilities);
    void* SetTime;
    void* GetWakeupTime;
    void* SetWakeupTime;
    EFI_STATUS (*SetVirtualAddressMap)(UINTN memoryMapSize, UINTN descriptorSize,
                                       uint32_t descriptorVersion, void* virtualMap);
    EFI_STATUS (*ConvertPointer)(UINTN debugDisposition, void** address);
    EFI_GET_VARIABLE GetVariable;
    void* GetNextVariableName;
    EFI_SET_VARIABLE SetVariable;
};

struct EFI_SYSTEM_TABLE {
    EFI_TABLE_HEADER                 Hdr;
    CHAR16*                          FirmwareVendor;
    uint32_t                         FirmwareRevision;
    EFI_HANDLE                       ConsoleInHandle;
    void*                            ConIn;
    EFI_HANDLE                       ConsoleOutHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* ConOut;
    EFI_HANDLE                       StandardErrorHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* StdErr;
    EFI_RUNTIME_SERVICES*            RuntimeServices;
    EFI_BOOT_SERVICES*               BootServices;
    UINTN                            NumberOfTableEntries;
    void*                            ConfigurationTable;
};

struct EFI_LOADED_IMAGE_PROTOCOL {
    uint32_t          Revision;
    EFI_HANDLE        ParentHandle;
    EFI_SYSTEM_TABLE* SystemTable;
    EFI_HANDLE        DeviceHandle;
    void*             FilePath;
    void*             Reserved;
    uint32_t          LoadOptionsSize;
    void*             LoadOptions;
    void*             ImageBase;
    uint64_t          ImageSize;
    uint32_t          ImageCodeType;
    uint32_t          ImageDataType;
    void*             Unload;
};

struct EFI_DEVICE_PATH_PROTOCOL {
    uint8_t Type;
    uint8_t SubType;
    uint8_t Length[2];
};
constexpr uint8_t MEDIA_DEVICE_PATH      = 0x04;
constexpr uint8_t MEDIA_FILEPATH_DP      = 0x04;
constexpr uint8_t END_DEVICE_PATH_TYPE   = 0x7F;
constexpr uint8_t END_ENTIRE_DEVICE_PATH = 0xFF;

constexpr uint32_t EfiLoaderCode = 1;
constexpr uint32_t EfiLoaderData = 2;

struct EFI_CONFIGURATION_TABLE {
    EFI_GUID VendorGuid;
    void*    VendorTable;
};

struct EFI_FILE_PROTOCOL;
struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

struct EFI_FILE_PROTOCOL {
    uint64_t Revision;
    EFI_STATUS (*Open)(EFI_FILE_PROTOCOL* self, EFI_FILE_PROTOCOL** newHandle,
                       const CHAR16* fileName, uint64_t openMode,
                       uint64_t attributes);
    EFI_STATUS (*Close)(EFI_FILE_PROTOCOL* self);
    void* Delete;
    EFI_STATUS (*Read)(EFI_FILE_PROTOCOL* self, UINTN* bufferSize, void* buffer);
    void* Write;
    void* GetPosition;
    void* SetPosition;
    void* GetInfo;
    void* SetInfo;
    void* Flush;
};

struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
    uint64_t Revision;
    EFI_STATUS (*OpenVolume)(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* self,
                             EFI_FILE_PROTOCOL** root);
};

constexpr uint64_t EFI_FILE_MODE_READ = 0x0000000000000001ull;

struct EFI_ACPI_DESCRIPTION_HEADER {
    uint32_t Signature;
    uint32_t Length;
    uint8_t  Revision;
    uint8_t  Checksum;
    uint8_t  OemId[6];
    uint8_t  OemTableId[8];
    uint32_t OemRevision;
    uint32_t CreatorId;
    uint32_t CreatorRevision;
};

struct EFI_ACPI_RSDP {
    uint8_t  Signature[8];
    uint8_t  Checksum;
    uint8_t  OemId[6];
    uint8_t  Revision;
    uint32_t RsdtAddress;
    uint32_t Length;
    uint64_t XsdtAddress;
    uint8_t  ExtendedChecksum;
    uint8_t  Reserved[3];
};

inline constexpr EFI_GUID EFI_GLOBAL_VARIABLE_GUID = {0x8BE4DF61, 0x93CA, 0x11D2, {0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}};
inline constexpr EFI_GUID EFI_LOADED_IMAGE_PROTOCOL_GUID = {0x5B1B31A1, 0x9562, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
inline constexpr EFI_GUID EFI_DEVICE_PATH_PROTOCOL_GUID = {0x09576E91, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
inline constexpr EFI_GUID EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID = {0x964E5B22, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
inline constexpr EFI_GUID EFI_ACPI_20_TABLE_GUID = {0x8868E871, 0xE4F1, 0x11D3, {0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81}};
inline constexpr EFI_GUID EFI_ACPI_10_TABLE_GUID = {0xEB9D2D30, 0x2D88, 0x11D3, {0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};

struct EFI_TCG2_PROTOCOL;
struct EFI_TCG2_PROTOCOL {
    void* GetCapability;
    EFI_STATUS (*GetEventLog)(EFI_TCG2_PROTOCOL* self, uint32_t eventLogFormat,
                              EFI_PHYSICAL_ADDRESS* eventLogLocation,
                              EFI_PHYSICAL_ADDRESS* eventLogLastEntry,
                              BOOLEAN* eventLogTruncated);
    EFI_STATUS (*HashLogExtendEvent)(EFI_TCG2_PROTOCOL* self, uint64_t flags,
                                     EFI_PHYSICAL_ADDRESS dataToHash,
                                     uint64_t dataToHashLen, void* efiTcgEvent);
    void* SubmitCommand;
    void* GetActivePcrBanks;
    void* SetActivePcrBanks;
    void* GetResultOfSetActivePcrBanks;
};

inline constexpr EFI_GUID EFI_TCG2_PROTOCOL_GUID = {0x607F766C, 0x7455, 0x42BE, {0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F}};
