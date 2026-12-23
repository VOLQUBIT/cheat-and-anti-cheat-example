// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <tbs.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "tbs.lib")
#pragma comment(lib, "ws2_32.lib")

namespace {
constexpr uint32_t kMaxFrame = 64 * 1024;
constexpr uint32_t kCustomMagic = 0x48545231;

enum : uint32_t {
    kCustomCertifyClaim = 1,
    kCustomPlatformClaim = 2,
    kCustomSignRequestKey = 3,
    kCustomPublicKeys = 4,
};

struct HostKeys {
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE aik = 0;
    NCRYPT_KEY_HANDLE request = 0;
};

uint32_t Get32(const uint8_t* data) {
    return (static_cast<uint32_t>(data[0]) << 24) |
           (static_cast<uint32_t>(data[1]) << 16) |
           (static_cast<uint32_t>(data[2]) << 8) |
           static_cast<uint32_t>(data[3]);
}

uint32_t GetLe32(const uint8_t* data) {
    return static_cast<uint32_t>(data[0]) |
           (static_cast<uint32_t>(data[1]) << 8) |
           (static_cast<uint32_t>(data[2]) << 16) |
           (static_cast<uint32_t>(data[3]) << 24);
}

uint16_t Get16(const uint8_t* data) {
    return static_cast<uint16_t>((data[0] << 8) | data[1]);
}

void Put16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

void Put32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

bool ReadExact(SOCKET socket, uint8_t* data, size_t size) {
    while (size > 0) {
        const int received = recv(socket, reinterpret_cast<char*>(data),
                                  static_cast<int>(size), 0);
        if (received <= 0) return false;
        data += received;
        size -= static_cast<size_t>(received);
    }
    return true;
}

bool WriteExact(SOCKET socket, const uint8_t* data, size_t size) {
    while (size > 0) {
        const int sent = send(socket, reinterpret_cast<const char*>(data),
                              static_cast<int>(size), 0);
        if (sent <= 0) return false;
        data += sent;
        size -= static_cast<size_t>(sent);
    }
    return true;
}

std::vector<uint8_t> FailureResponse() {
    std::vector<uint8_t> out = {0x80, 0x01, 0, 0, 0, 10,
                                0, 0, 1, 1};
    return out;
}

bool CreateContext(TBS_HCONTEXT* context) {
    TBS_CONTEXT_PARAMS2 params{};
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    return Tbsi_Context_Create(
               reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), context) ==
           TBS_SUCCESS;
}

bool Submit(TBS_HCONTEXT* context, const std::vector<uint8_t>& command,
            std::vector<uint8_t>* response) {
    response->assign(kMaxFrame, 0);
    UINT32 size = static_cast<UINT32>(response->size());
    TBS_RESULT status = Tbsip_Submit_Command(
        *context, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
        const_cast<BYTE*>(command.data()), static_cast<UINT32>(command.size()),
        response->data(), &size);
    if (status != TBS_SUCCESS) {
        if (*context) Tbsip_Context_Close(*context);
        *context = nullptr;
        if (!CreateContext(context)) return false;
        size = static_cast<UINT32>(response->size());
        status = Tbsip_Submit_Command(
            *context, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
            const_cast<BYTE*>(command.data()),
            static_cast<UINT32>(command.size()), response->data(), &size);
    }
    if (status != TBS_SUCCESS || size < 10 || size > kMaxFrame) return false;
    response->resize(size);
    return true;
}

bool OpenHostKeys(HostKeys* keys) {
    SECURITY_STATUS status = NCryptOpenStorageProvider(
        &keys->provider, MS_PLATFORM_KEY_STORAGE_PROVIDER, 0);
    if (status != ERROR_SUCCESS) return false;
    status = NCryptOpenKey(
        keys->provider, &keys->aik, L"AcDemoMachineAIK", 0,
        NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS) return false;
    status = NCryptOpenKey(
        keys->provider, &keys->request,
        L"AcDemoTpmAttestationRequestKey", 0,
        NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    return status == ERROR_SUCCESS;
}

void CloseHostKeys(HostKeys* keys) {
    if (keys->request) NCryptFreeObject(keys->request);
    if (keys->aik) NCryptFreeObject(keys->aik);
    if (keys->provider) NCryptFreeObject(keys->provider);
    *keys = {};
}

bool CreateClaim(NCRYPT_KEY_HANDLE subject, NCRYPT_KEY_HANDLE authority,
                 DWORD claimType, NCryptBufferDesc* parameters,
                 std::vector<uint8_t>* blob) {
    DWORD size = 0;
    SECURITY_STATUS status = NCryptCreateClaim(
        subject, authority, claimType, parameters,
        nullptr, 0, &size, 0);
    if (status != ERROR_SUCCESS || size == 0 || size > kMaxFrame) {
        return false;
    }
    blob->resize(size);
    status = NCryptCreateClaim(
        subject, authority, claimType, parameters,
        blob->data(), size, &size, 0);
    if (status != ERROR_SUCCESS || size == 0 || size > blob->size()) {
        blob->clear();
        return false;
    }
    blob->resize(size);
    return true;
}

bool GetCertificate(NCRYPT_KEY_HANDLE key, std::vector<uint8_t>* cert) {
    DWORD size = 0;
    SECURITY_STATUS status = NCryptGetProperty(
        key, NCRYPT_CERTIFICATE_PROPERTY, nullptr, 0, &size, 0);
    if (status != ERROR_SUCCESS || size == 0 || size > kMaxFrame) {
        return false;
    }
    cert->resize(size);
    status = NCryptGetProperty(
        key, NCRYPT_CERTIFICATE_PROPERTY,
        cert->data(), size, &size, 0);
    if (status != ERROR_SUCCESS || size == 0 || size > cert->size()) {
        cert->clear();
        return false;
    }
    cert->resize(size);
    return true;
}

bool MakeNonceParameters(const std::vector<uint8_t>& nonce,
                         NCryptBuffer* buffer, NCryptBufferDesc* desc,
                         DWORD bufferType) {
    if (nonce.empty()) return false;
    *buffer = {};
    buffer->cbBuffer = static_cast<DWORD>(nonce.size());
    buffer->BufferType = bufferType;
    buffer->pvBuffer = const_cast<uint8_t*>(nonce.data());
    *desc = {};
    desc->ulVersion = BCRYPTBUFFER_VERSION;
    desc->cBuffers = 1;
    desc->pBuffers = buffer;
    return true;
}

bool ParseAwak(const std::vector<uint8_t>& blob,
               std::vector<uint8_t>* requestPublic,
               std::vector<uint8_t>* requestQualifiedName) {
    if (blob.size() < 24 || std::memcmp(blob.data(), "AWAK", 4) != 0) {
        return false;
    }
    const uint32_t attestOffset = GetLe32(blob.data() + 8);
    const uint32_t attestSize = GetLe32(blob.data() + 12);
    const uint32_t signatureSize = GetLe32(blob.data() + 16);
    const uint32_t publicSize = GetLe32(blob.data() + 20);
    if (attestOffset != 24 || attestSize < 8 ||
        static_cast<uint64_t>(attestOffset) + attestSize > blob.size()) {
        return false;
    }
    const uint64_t publicOffset =
        static_cast<uint64_t>(attestOffset) + attestSize + signatureSize;
    if (publicSize == 0 ||
        publicOffset + publicSize > blob.size()) {
        return false;
    }
    requestPublic->assign(
        blob.begin() + static_cast<ptrdiff_t>(publicOffset),
        blob.begin() + static_cast<ptrdiff_t>(publicOffset + publicSize));

    const uint8_t* attest = blob.data() + attestOffset;
    size_t offset = 6;
    if (offset + 2 > attestSize) return false;
    offset += 2 + Get16(attest + offset);
    if (offset + 2 > attestSize) return false;
    offset += 2 + Get16(attest + offset);
    offset += 17 + 8;
    if (offset + 2 > attestSize) return false;
    offset += 2 + Get16(attest + offset);
    if (offset + 2 > attestSize) return false;
    const uint16_t qualifiedNameSize = Get16(attest + offset);
    offset += 2;
    if (offset + qualifiedNameSize > attestSize ||
        qualifiedNameSize == 0) {
        return false;
    }
    requestQualifiedName->assign(
        attest + offset, attest + offset + qualifiedNameSize);
    return true;
}

bool ParseAlpt(const std::vector<uint8_t>& blob,
               std::vector<uint8_t>* hostPcrs,
               std::vector<uint8_t>* qualifiedSigner,
               std::vector<uint8_t>* clockInfo) {
    if (blob.size() < 24 || std::memcmp(blob.data(), "ALPT", 4) != 0) {
        return false;
    }
    const uint32_t signatureSize = GetLe32(blob.data() + 12);
    const uint32_t attestSize = GetLe32(blob.data() + 16);
    const uint32_t pcrSize = GetLe32(blob.data() + 20);
    const uint64_t attestOffset = 24ull + signatureSize;
    const uint64_t pcrOffset = attestOffset + attestSize;
    if (attestSize < 6 || pcrSize != 24u * 32u ||
        pcrOffset + pcrSize > blob.size()) {
        return false;
    }
    const uint8_t* attest = blob.data() + attestOffset;
    const uint16_t signerSize = Get16(attest + 6);
    if (8u + signerSize > attestSize) return false;
    qualifiedSigner->assign(attest + 8, attest + 8 + signerSize);
    size_t offset = 6;
    if (offset + 2 > attestSize) return false;
    offset += 2 + Get16(attest + offset);
    if (offset + 2 > attestSize) return false;
    offset += 2 + Get16(attest + offset);
    if (offset + 17 > attestSize) return false;
    clockInfo->assign(attest + offset, attest + offset + 17);
    hostPcrs->assign(
        blob.begin() + static_cast<ptrdiff_t>(pcrOffset),
        blob.begin() + static_cast<ptrdiff_t>(pcrOffset + pcrSize));
    return true;
}

bool BuildPublicKeysResponse(HostKeys* keys, std::vector<uint8_t>* response) {
    std::vector<uint8_t> aikClaim;
    if (!CreateClaim(keys->aik, keys->aik,
                     NCRYPT_CLAIM_AUTHORITY_ONLY, nullptr, &aikClaim) ||
        aikClaim.size() < 28 ||
        std::memcmp(aikClaim.data(), "KAST", 4) != 0) {
        return false;
    }
    const uint64_t aikPublicOffset = 0x1c;
    const uint32_t aikPublicSize =
        static_cast<uint32_t>(Get16(aikClaim.data() + aikPublicOffset)) + 2u;
    if (aikPublicSize == 0 ||
        aikPublicOffset + aikPublicSize > aikClaim.size()) {
        return false;
    }
    std::vector<uint8_t> aikPublic(
        aikClaim.begin() + aikPublicOffset,
        aikClaim.begin() + aikPublicOffset + aikPublicSize);

    std::vector<uint8_t> awak;
    if (!CreateClaim(keys->request, keys->aik,
                     NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY_V2, nullptr, &awak)) {
        return false;
    }
    std::vector<uint8_t> requestPublic;
    std::vector<uint8_t> requestQualifiedName;
    if (!ParseAwak(awak, &requestPublic, &requestQualifiedName)) return false;

    uint8_t pcrMask[4] = {0xFF, 0xFF, 0xFF, 0x00};
    uint8_t nonce[32]{};
    NCryptBuffer buffers[2]{};
    buffers[0].cbBuffer = sizeof(nonce);
    buffers[0].BufferType = NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE;
    buffers[0].pvBuffer = nonce;
    buffers[1].cbBuffer = sizeof(pcrMask);
    buffers[1].BufferType = NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK;
    buffers[1].pvBuffer = pcrMask;
    NCryptBufferDesc params{};
    params.ulVersion = BCRYPTBUFFER_VERSION;
    params.cBuffers = 2;
    params.pBuffers = &buffers[0];
    std::vector<uint8_t> alpt;
    if (!CreateClaim(keys->request, keys->aik,
                     NCRYPT_CLAIM_PLATFORM, &params, &alpt)) {
        return false;
    }
    std::vector<uint8_t> hostPcrs;
    std::vector<uint8_t> qualifiedSigner;
    std::vector<uint8_t> clockInfo;
    if (!ParseAlpt(alpt, &hostPcrs, &qualifiedSigner, &clockInfo)) return false;

    std::vector<uint8_t> cert;
    if (!GetCertificate(keys->aik, &cert)) return false;

    response->clear();
    Put16(*response, static_cast<uint16_t>(aikPublic.size()));
    response->insert(response->end(), aikPublic.begin(), aikPublic.end());
    Put16(*response, static_cast<uint16_t>(requestPublic.size()));
    response->insert(response->end(), requestPublic.begin(), requestPublic.end());
    Put16(*response, static_cast<uint16_t>(cert.size()));
    response->insert(response->end(), cert.begin(), cert.end());
    Put16(*response, static_cast<uint16_t>(hostPcrs.size()));
    response->insert(response->end(), hostPcrs.begin(), hostPcrs.end());
    Put16(*response, static_cast<uint16_t>(qualifiedSigner.size()));
    response->insert(response->end(), qualifiedSigner.begin(),
                     qualifiedSigner.end());
    Put16(*response, static_cast<uint16_t>(clockInfo.size()));
    response->insert(response->end(), clockInfo.begin(), clockInfo.end());
    Put16(*response, static_cast<uint16_t>(requestQualifiedName.size()));
    response->insert(response->end(), requestQualifiedName.begin(),
                     requestQualifiedName.end());
    return response->size() <= kMaxFrame;
}

bool HandleCustom(HostKeys* keys, uint32_t command,
                  const std::vector<uint8_t>& payload,
                  std::vector<uint8_t>* response) {
    response->clear();
    if (!keys->aik || !keys->request) return false;
    switch (command) {
    case kCustomCertifyClaim: {
        NCryptBuffer buffer{};
        NCryptBufferDesc params{};
        NCryptBufferDesc* parameterList = nullptr;
        if (!payload.empty()) {
            if (!MakeNonceParameters(
                    payload, &buffer, &params,
                    NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE)) {
                return false;
            }
            parameterList = &params;
        }
        return CreateClaim(
            keys->request, keys->aik,
            NCRYPT_CLAIM_WEB_AUTH_SUBJECT_ONLY_V2,
            parameterList, response);
    }
    case kCustomPlatformClaim: {
        uint8_t pcrMask[4] = {0xFF, 0xFF, 0xFF, 0x00};
        NCryptBuffer buffers[2]{};
        buffers[0].cbBuffer = static_cast<DWORD>(payload.size());
        buffers[0].BufferType = NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE;
        buffers[0].pvBuffer = const_cast<uint8_t*>(payload.data());
        buffers[1].cbBuffer = sizeof(pcrMask);
        buffers[1].BufferType = NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK;
        buffers[1].pvBuffer = pcrMask;
        NCryptBufferDesc params{};
        params.ulVersion = BCRYPTBUFFER_VERSION;
        params.cBuffers = payload.empty() ? 1 : 2;
        params.pBuffers = payload.empty() ? &buffers[1] : &buffers[0];
        return CreateClaim(
            keys->request, keys->aik,
            NCRYPT_CLAIM_PLATFORM, &params, response);
    }
    case kCustomSignRequestKey: {
        if (payload.size() < 6) return false;
        const uint16_t scheme = Get16(payload.data());
        const uint16_t hashAlg = Get16(payload.data() + 2);
        const uint16_t digestSize = Get16(payload.data() + 4);
        if (payload.size() != static_cast<size_t>(6 + digestSize) ||
            digestSize == 0 || digestSize > 64) {
            return false;
        }
        LPCWSTR hashName = nullptr;
        DWORD saltSize = 0;
        switch (hashAlg) {
        case 0x0004: hashName = BCRYPT_SHA1_ALGORITHM; saltSize = 20; break;
        case 0x000b: hashName = BCRYPT_SHA256_ALGORITHM; saltSize = 32; break;
        case 0x000c: hashName = BCRYPT_SHA384_ALGORITHM; saltSize = 48; break;
        case 0x000d: hashName = BCRYPT_SHA512_ALGORITHM; saltSize = 64; break;
        default: return false;
        }
        BCRYPT_PSS_PADDING_INFO pss{};
        BCRYPT_PKCS1_PADDING_INFO pkcs1{};
        void* paddingInfo = nullptr;
        DWORD flags = 0;
        if (scheme == 0x0016) {
            pss.pszAlgId = hashName;
            pss.cbSalt = saltSize;
            paddingInfo = &pss;
            flags = NCRYPT_PAD_PSS_FLAG;
        } else if (scheme == 0x0014 || scheme == 0x0010) {
            pkcs1.pszAlgId = hashName;
            paddingInfo = &pkcs1;
            flags = NCRYPT_PAD_PKCS1_FLAG;
        } else {
            return false;
        }
        DWORD signatureSize = 0;
        SECURITY_STATUS status = NCryptSignHash(
            keys->request, paddingInfo,
            const_cast<uint8_t*>(payload.data() + 6), digestSize,
            nullptr, 0, &signatureSize, flags);
        if (status != ERROR_SUCCESS || signatureSize == 0 ||
            signatureSize > kMaxFrame) {
            return false;
        }
        response->resize(signatureSize);
        status = NCryptSignHash(
            keys->request, paddingInfo,
            const_cast<uint8_t*>(payload.data() + 6), digestSize,
            response->data(), signatureSize, &signatureSize, flags);
        if (status != ERROR_SUCCESS || signatureSize == 0 ||
            signatureSize > response->size()) {
            response->clear();
            return false;
        }
        response->resize(signatureSize);
        return true;
    }
    case kCustomPublicKeys:
        return BuildPublicKeysResponse(keys, response);
    default:
        return false;
    }
}

std::string ParseListenAddress(int argc, char** argv) {
    std::string listen = "127.0.0.1:2323";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--listen") == 0) listen = argv[i + 1];
    }
    return listen;
}

std::string ParseLogPath(int argc, char** argv) {
    std::string logPath = "C:\\acdemo-vtpm\\host-tpm-bridge.log";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--log") == 0) logPath = argv[i + 1];
    }
    return logPath;
}
}

int main(int argc, char** argv) {
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
        std::fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    TBS_HCONTEXT context = nullptr;
    if (!CreateContext(&context)) {
        std::fprintf(stderr, "Tbsi_Context_Create failed\n");
        WSACleanup();
        return 1;
    }
    HostKeys hostKeys;
    if (!OpenHostKeys(&hostKeys)) {
        std::fprintf(stderr, "failed to open host AIK/request key\n");
        Tbsip_Context_Close(context);
        WSACleanup();
        return 1;
    }

    const std::string listenAddress = ParseListenAddress(argc, argv);
    const std::string logPath = ParseLogPath(argc, argv);
    const size_t separator = listenAddress.rfind(':');
    if (separator == std::string::npos) {
        std::fprintf(stderr, "invalid --listen address\n");
        Tbsip_Context_Close(context);
        WSACleanup();
        return 1;
    }
    const std::string host = listenAddress.substr(0, separator);
    const std::string portText = listenAddress.substr(separator + 1);
    const int port = std::atoi(portText.c_str());
    if (port <= 0 || port > 65535) {
        std::fprintf(stderr, "invalid port\n");
        Tbsip_Context_Close(context);
        WSACleanup();
        return 1;
    }

    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        std::fprintf(stderr, "socket failed\n");
        Tbsip_Context_Close(context);
        WSACleanup();
        return 1;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<uint16_t>(port));
    if (inet_pton(AF_INET, host.c_str(), &address.sin_addr) != 1 ||
        bind(listener, reinterpret_cast<sockaddr*>(&address),
             sizeof(address)) == SOCKET_ERROR ||
        listen(listener, 4) == SOCKET_ERROR) {
        std::fprintf(stderr, "bind/listen failed: %d\n", WSAGetLastError());
        closesocket(listener);
        Tbsip_Context_Close(context);
        WSACleanup();
        return 1;
    }

    std::fprintf(stderr, "host TPM bridge listening on %s\n",
                 listenAddress.c_str());
    FILE* logFile = std::fopen(logPath.c_str(), "a");
    if (!logFile) {
        std::fprintf(stderr, "cannot open bridge log %s\n", logPath.c_str());
    }
    for (;;) {
        SOCKET client = accept(listener, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;
        for (;;) {
            uint8_t prefix[4];
            if (!ReadExact(client, prefix, sizeof(prefix))) break;
            const uint32_t prefixValue = Get32(prefix);
            if (prefixValue == kCustomMagic) {
                uint8_t header[8];
                if (!ReadExact(client, header, sizeof(header))) break;
                const uint32_t customCommand = Get32(header);
                const uint32_t payloadSize = Get32(header + 4);
                if (payloadSize > kMaxFrame) break;
                std::vector<uint8_t> payload(payloadSize);
                if (payloadSize &&
                    !ReadExact(client, payload.data(), payload.size())) {
                    break;
                }
                std::vector<uint8_t> response;
                const bool ok = HandleCustom(
                    &hostKeys, customCommand, payload, &response);
                if (logFile) {
                    std::fprintf(
                        logFile,
                        "%llu custom=0x%08x ok=%u request=%zu response=%zu\n",
                        static_cast<unsigned long long>(GetTickCount64()),
                        customCommand, ok ? 1u : 0u, payload.size(),
                        response.size());
                    std::fflush(logFile);
                }
                std::vector<uint8_t> framed;
                framed.reserve(12 + response.size());
                Put32(framed, kCustomMagic);
                Put32(framed, ok ? 0u : 1u);
                Put32(framed, static_cast<uint32_t>(response.size()));
                framed.insert(framed.end(), response.begin(), response.end());
                if (!WriteExact(client, framed.data(), framed.size())) break;
                continue;
            }
            const uint32_t size = prefixValue;
            if (size < 10 || size > kMaxFrame) break;
            std::vector<uint8_t> command(size);
            if (!ReadExact(client, command.data(), command.size())) break;
            std::vector<uint8_t> response;
            if (!Submit(&context, command, &response)) {
                response = FailureResponse();
            }
            if (logFile) {
                const uint32_t commandCode =
                    command.size() >= 10 ? Get32(command.data() + 6) : 0;
                const uint32_t responseCode =
                    response.size() >= 10 ? Get32(response.data() + 6) : 0;
                std::fprintf(logFile,
                             "%llu command=0x%08x response=0x%08x size=%zu\n",
                             static_cast<unsigned long long>(GetTickCount64()),
                             commandCode, responseCode, command.size());
                std::fflush(logFile);
            }
            std::vector<uint8_t> framed;
            framed.reserve(4 + response.size());
            Put32(framed, static_cast<uint32_t>(response.size()));
            framed.insert(framed.end(), response.begin(), response.end());
            if (!WriteExact(client, framed.data(), framed.size())) break;
        }
        closesocket(client);
    }

    closesocket(listener);
    CloseHostKeys(&hostKeys);
    Tbsip_Context_Close(context);
    WSACleanup();
    return 0;
}
