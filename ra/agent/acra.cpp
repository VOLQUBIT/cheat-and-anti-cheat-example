// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <tbs.h>
#include <wincrypt.h>
#include "att_manager.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <string>
#include <vector>
#include "../../kernel/include/acdemo.h"

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "tbs.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "azure-attest-manager.lib")

namespace {

constexpr uint16_t kTpmStNoSessions = 0x8001;
constexpr uint16_t kTpmStSessions = 0x8002;
constexpr uint32_t kTpmCcCreatePrimary = 0x00000131;
constexpr uint32_t kTpmCcActivateCredential = 0x00000147;
constexpr uint32_t kTpmCcPolicySecret = 0x00000151;
constexpr uint32_t kTpmCcQuote = 0x00000158;
constexpr uint32_t kTpmCcPcrRead = 0x0000017e;
constexpr uint32_t kTpmCcFlushContext = 0x00000165;
constexpr uint32_t kTpmCcStartAuthSession = 0x00000176;
constexpr uint32_t kTpmRhEndorsement = 0x4000000b;
constexpr uint32_t kTpmRhNull = 0x40000007;
constexpr uint32_t kTpmRsPw = 0x40000009;
constexpr uint16_t kTpmAlgRsa = 0x0001;
constexpr uint16_t kTpmAlgAes = 0x0006;
constexpr uint16_t kTpmAlgSha256 = 0x000b;
constexpr uint16_t kTpmAlgNull = 0x0010;
constexpr uint16_t kTpmAlgRsassa = 0x0014;
constexpr uint16_t kTpmAlgCfb = 0x0043;
constexpr uint8_t kTpmSePolicy = 0x01;
constexpr uint32_t kTpmAkAttributes = 0x00050072;
constexpr uint32_t kTpmEkAttributes = 0x000300b2;
constexpr wchar_t kAzureAttestationRequestKeyName[] =
    L"AcDemoTpmAttestationRequestKey";
constexpr char kRaCertificateSha256[] =
    "77e55612a089a02ebf43043ed5decd6d0d070e657735e16f90f5504e25ea89fa";

bool BcryptOk(NTSTATUS status) {
    return status >= 0;
}

struct Sha256 {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> object;
    bool ok = false;

    Sha256() {
        if (!BcryptOk(BCryptOpenAlgorithmProvider(
                &algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) return;
        DWORD objectLength = 0, result = 0;
        if (!BcryptOk(BCryptGetProperty(
                algorithm, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &result, 0))) {
            return;
        }
        object.resize(objectLength);
        if (!BcryptOk(BCryptCreateHash(
                algorithm, &hash, object.data(), objectLength, nullptr, 0, 0))) {
            return;
        }
        ok = true;
    }
    ~Sha256() {
        if (hash) BCryptDestroyHash(hash);
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    bool Update(const void* data, size_t size) {
        if (!ok) return false;
        const auto* bytes = static_cast<const uint8_t*>(data);
        while (size > 0) {
            const ULONG chunk = static_cast<ULONG>(std::min<size_t>(size, 1 << 30));
            if (!BcryptOk(BCryptHashData(hash, const_cast<PUCHAR>(bytes), chunk, 0))) {
                ok = false;
                return false;
            }
            bytes += chunk;
            size -= chunk;
        }
        return true;
    }
    bool Finish(uint8_t output[32]) {
        if (!ok) return false;
        ok = BcryptOk(BCryptFinishHash(hash, output, 32, 0));
        return ok;
    }
};

bool Sha256Bytes(const void* data, size_t size, uint8_t output[32]) {
    Sha256 hash;
    return hash.Update(data, size) && hash.Finish(output);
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

void PutBytes(std::vector<uint8_t>& out, const void* data, size_t size) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    out.insert(out.end(), bytes, bytes + size);
}

void PutTpm2b(std::vector<uint8_t>& out, const void* data, size_t size) {
    Put16(out, static_cast<uint16_t>(size));
    if (size) PutBytes(out, data, size);
}

uint16_t Get16(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
}

uint32_t Get32(const std::vector<uint8_t>& data, size_t offset) {
    return (static_cast<uint32_t>(data[offset]) << 24) |
           (static_cast<uint32_t>(data[offset + 1]) << 16) |
           (static_cast<uint32_t>(data[offset + 2]) << 8) |
           static_cast<uint32_t>(data[offset + 3]);
}

void PatchCommandSize(std::vector<uint8_t>& command) {
    const uint32_t size = static_cast<uint32_t>(command.size());
    command[2] = static_cast<uint8_t>(size >> 24);
    command[3] = static_cast<uint8_t>(size >> 16);
    command[4] = static_cast<uint8_t>(size >> 8);
    command[5] = static_cast<uint8_t>(size);
}

std::string Hex(const uint8_t* data, size_t size) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string text(size * 2, '\0');
    for (size_t index = 0; index < size; index++) {
        text[index * 2] = kDigits[data[index] >> 4];
        text[index * 2 + 1] = kDigits[data[index] & 0x0f];
    }
    return text;
}

std::string Hex(const std::vector<uint8_t>& data) {
    return Hex(data.data(), data.size());
}

bool FromHex(const std::string& text, std::vector<uint8_t>& output) {
    if ((text.size() & 1) != 0) return false;
    output.clear();
    output.reserve(text.size() / 2);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t index = 0; index < text.size(); index += 2) {
        const int high = nibble(text[index]);
        const int low = nibble(text[index + 1]);
        if (high < 0 || low < 0) return false;
        output.push_back(static_cast<uint8_t>((high << 4) | low));
    }
    return true;
}

bool Base64Encode(const std::vector<uint8_t>& data, std::string& output) {
    DWORD chars = 0;
    if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              nullptr, &chars)) {
        return false;
    }
    output.resize(chars);
    if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              output.data(), &chars)) {
        return false;
    }
    output.resize(chars);
    return true;
}

bool Base64Decode(const std::string& text, std::vector<uint8_t>& output) {
    DWORD bytes = 0;
    if (!CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()),
                              CRYPT_STRING_BASE64, nullptr, &bytes, nullptr, nullptr)) {
        return false;
    }
    output.resize(bytes);
    if (!CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()),
                              CRYPT_STRING_BASE64, output.data(), &bytes,
                              nullptr, nullptr)) {
        output.clear();
        return false;
    }
    output.resize(bytes);
    return true;
}

std::string Base64UrlEncode(const std::vector<uint8_t>& data) {
    std::string text;
    if (!Base64Encode(data, text)) return {};
    for (char& value : text) {
        if (value == '+') value = '-';
        else if (value == '/') value = '_';
    }
    while (!text.empty() && text.back() == '=') text.pop_back();
    return text;
}

bool Base64UrlDecode(std::string text, std::vector<uint8_t>& output) {
    for (char& value : text) {
        if (value == '-') value = '+';
        else if (value == '_') value = '/';
    }
    while (text.size() % 4 != 0) text.push_back('=');
    return Base64Decode(text, output);
}

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& output) {
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 1024 * 1024) {
        CloseHandle(file);
        return false;
    }
    output.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const bool ok = ReadFile(
        file, output.data(), static_cast<DWORD>(output.size()), &read, nullptr) &&
        read == output.size();
    CloseHandle(file);
    if (!ok) output.clear();
    return ok;
}

bool HashFile(const wchar_t* path, uint8_t output[32]) {
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    Sha256 hash;
    uint8_t buffer[64 * 1024];
    bool ok = hash.ok;
    while (ok) {
        DWORD read = 0;
        if (!ReadFile(file, buffer, sizeof(buffer), &read, nullptr)) {
            ok = false;
            break;
        }
        if (read == 0) break;
        ok = hash.Update(buffer, read);
    }
    CloseHandle(file);
    return ok && hash.Finish(output);
}

std::string JsonEscape(const std::string& text) {
    std::string out;
    for (unsigned char c : text) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char escaped[8];
                std::snprintf(escaped, sizeof(escaped), "\\u%04x", c);
                out += escaped;
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    return out;
}

std::string ExtractJsonString(const std::string& json, const std::string& field) {
    const std::string prefix = "\"" + field + "\":\"";
    const size_t start = json.find(prefix);
    if (start == std::string::npos) return {};
    const size_t valueStart = start + prefix.size();
    const size_t end = json.find('"', valueStart);
    if (end == std::string::npos) return {};
    return json.substr(valueStart, end - valueStart);
}

bool HttpPost(const std::wstring& url, const std::string& requestBody,
              std::string& responseBody, DWORD& statusCode) {
    URL_COMPONENTS components{};
    components.dwStructSize = sizeof(components);
    wchar_t hostName[256]{};
    wchar_t path[1024]{};
    wchar_t extraInfo[512]{};
    components.lpszHostName = hostName;
    components.dwHostNameLength = static_cast<DWORD>(std::size(hostName));
    components.lpszUrlPath = path;
    components.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    components.lpszExtraInfo = extraInfo;
    components.dwExtraInfoLength = static_cast<DWORD>(std::size(extraInfo));
    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &components)) {
        std::printf("WinHttpCrackUrl failed: %lu\n", GetLastError());
        return false;
    }

    HINTERNET session = WinHttpOpen(L"AcDemoRA/1.0",
                                    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        std::printf("WinHttpOpen failed: %lu\n", GetLastError());
        return false;
    }
    WinHttpSetTimeouts(session, 5000, 5000, 30000, 30000);
    HINTERNET connect = WinHttpConnect(session, components.lpszHostName,
                                       components.nPort, 0);
    if (!connect) {
        std::printf("WinHttpConnect failed: %lu\n", GetLastError());
        WinHttpCloseHandle(session);
        return false;
    }
    const DWORD flags = components.nScheme == INTERNET_SCHEME_HTTPS
                            ? WINHTTP_FLAG_SECURE : 0;
    if (components.nScheme != INTERNET_SCHEME_HTTPS) {
        std::printf("RA server must use HTTPS\n");
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return false;
    }
    std::wstring requestPath = components.lpszUrlPath;
    if (components.dwExtraInfoLength > 0) {
        requestPath.append(extraInfo, components.dwExtraInfoLength);
    }
    HINTERNET request = WinHttpOpenRequest(connect, L"POST", requestPath.c_str(),
                                           nullptr, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request) {
        std::printf("WinHttpOpenRequest failed: %lu\n", GetLastError());
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return false;
    }

    const wchar_t* headers = L"Content-Type: application/json\r\n";
    bool ok = WinHttpSendRequest(
        request, headers, static_cast<DWORD>(-1L),
        const_cast<char*>(requestBody.data()), static_cast<DWORD>(requestBody.size()),
        static_cast<DWORD>(requestBody.size()), 0) &&
        WinHttpReceiveResponse(request, nullptr);
    if (ok) {
        PCCERT_CONTEXT serverCertificate = nullptr;
        DWORD certificateSize = sizeof(serverCertificate);
        if (!WinHttpQueryOption(
                request, WINHTTP_OPTION_SERVER_CERT_CONTEXT,
                &serverCertificate, &certificateSize) ||
            !serverCertificate) {
            std::printf("cannot query RA server certificate\n");
            ok = false;
        } else {
            uint8_t certificateDigest[32]{};
            const bool hashed = Sha256Bytes(
                serverCertificate->pbCertEncoded,
                serverCertificate->cbCertEncoded,
                certificateDigest);
            const std::string actual = hashed
                ? Hex(certificateDigest, 32)
                : std::string();
            CertFreeCertificateContext(serverCertificate);
            if (!hashed || actual != kRaCertificateSha256) {
                std::printf("RA server certificate pin mismatch\n");
                ok = false;
            }
        }
    }
    statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    if (ok) {
        ok = WinHttpQueryHeaders(
            request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize,
            WINHTTP_NO_HEADER_INDEX);
    }
    responseBody.clear();
    while (ok) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request, &available)) {
            ok = false;
            break;
        }
        if (available == 0) break;
        const size_t oldSize = responseBody.size();
        responseBody.resize(oldSize + available);
        DWORD read = 0;
        if (!WinHttpReadData(request, responseBody.data() + oldSize, available, &read)) {
            ok = false;
            break;
        }
        responseBody.resize(oldSize + read);
    }
    if (!ok) std::printf("HTTP POST failed: %lu\n", GetLastError());
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return ok;
}

class Tpm {
public:
    TBS_HCONTEXT context = nullptr;

    bool Open() {
        TBS_CONTEXT_PARAMS2 params2{};
        params2.version = TBS_CONTEXT_VERSION_TWO;
        params2.includeTpm20 = 1;
        TBS_RESULT result = Tbsi_Context_Create(
            reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params2), &context);
        if (result != TBS_SUCCESS) {
            TBS_CONTEXT_PARAMS params{};
            params.version = TBS_CONTEXT_VERSION_ONE;
            result = Tbsi_Context_Create(&params, &context);
        }
        if (result != TBS_SUCCESS) {
            std::printf("Tbsi_Context_Create failed: 0x%08X\n", result);
            return false;
        }
        return true;
    }
    ~Tpm() {
        if (context) Tbsip_Context_Close(context);
    }
    bool Submit(const std::vector<uint8_t>& command, std::vector<uint8_t>& response) {
        response.resize(64 * 1024);
        UINT32 size = static_cast<UINT32>(response.size());
        const TBS_RESULT result = Tbsip_Submit_Command(
            context, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
            command.data(), static_cast<UINT32>(command.size()),
            response.data(), &size);
        if (result != TBS_SUCCESS) {
            std::printf("Tbsip_Submit_Command failed: 0x%08X\n", result);
            return false;
        }
        response.resize(size);
        if (response.size() < 10) {
            std::printf("short TPM response\n");
            return false;
        }
        const uint32_t responseCode = Get32(response, 6);
        if (responseCode != 0) {
            std::printf("TPM command 0x%08X failed: TPM_RC 0x%08X\n",
                        Get32(command, 6), responseCode);
            return false;
        }
        return true;
    }
};

bool CreatePrimaryAk(Tpm& tpm, uint32_t& keyHandle, std::vector<uint8_t>& outPublic,
                     uint16_t scheme = kTpmAlgRsassa) {
    std::vector<uint8_t> command;
    Put16(command, kTpmStSessions);
    Put32(command, 0);
    Put32(command, kTpmCcCreatePrimary);
    Put32(command, kTpmRhEndorsement);

    Put32(command, 9);
    Put32(command, kTpmRsPw);
    Put16(command, 0);
    command.push_back(0);
    Put16(command, 0);

    Put16(command, 4);
    Put16(command, 0);
    Put16(command, 0);

    std::vector<uint8_t> publicArea;
    Put16(publicArea, kTpmAlgRsa);
    Put16(publicArea, kTpmAlgSha256);
    Put32(publicArea, kTpmAkAttributes);
    PutTpm2b(publicArea, nullptr, 0);
    Put16(publicArea, kTpmAlgNull);
    Put16(publicArea, scheme);
    Put16(publicArea, kTpmAlgSha256);
    Put16(publicArea, 2048);
    Put32(publicArea, 0);
    PutTpm2b(publicArea, nullptr, 0);
    PutTpm2b(command, publicArea.data(), publicArea.size());
    PutTpm2b(command, nullptr, 0);
    Put32(command, 0);
    PatchCommandSize(command);

    std::vector<uint8_t> response;
    if (!tpm.Submit(command, response) || response.size() < 20) return false;
    keyHandle = Get32(response, 10);
    const uint32_t parameterSize = Get32(response, 14);
    const uint16_t publicSize = Get16(response, 18);
    if (parameterSize < 2u + publicSize || response.size() < 20u + publicSize) {
        std::printf("invalid CreatePrimary response\n");
        return false;
    }
    outPublic.assign(response.begin() + 18, response.begin() + 20 + publicSize);
    return true;
}

bool CreatePrimaryEk(Tpm& tpm, uint32_t& keyHandle, std::vector<uint8_t>& outPublic) {
    std::vector<uint8_t> command;
    Put16(command, kTpmStSessions);
    Put32(command, 0);
    Put32(command, kTpmCcCreatePrimary);
    Put32(command, kTpmRhEndorsement);
    Put32(command, 9);
    Put32(command, kTpmRsPw);
    Put16(command, 0);
    command.push_back(0);
    Put16(command, 0);

    Put16(command, 4);
    Put16(command, 0);
    Put16(command, 0);

    static constexpr uint8_t kEkPolicy[32] = {
        0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8,
        0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
        0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64,
        0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
    };
    std::vector<uint8_t> publicArea;
    Put16(publicArea, kTpmAlgRsa);
    Put16(publicArea, kTpmAlgSha256);
    Put32(publicArea, kTpmEkAttributes);
    PutTpm2b(publicArea, kEkPolicy, sizeof(kEkPolicy));
    Put16(publicArea, kTpmAlgAes);
    Put16(publicArea, 128);
    Put16(publicArea, kTpmAlgCfb);
    Put16(publicArea, kTpmAlgNull);
    Put16(publicArea, 2048);
    Put32(publicArea, 0);
    std::vector<uint8_t> unique(256, 0);
    PutTpm2b(publicArea, unique.data(), unique.size());
    PutTpm2b(command, publicArea.data(), publicArea.size());
    PutTpm2b(command, nullptr, 0);
    Put32(command, 0);
    PatchCommandSize(command);

    std::vector<uint8_t> response;
    if (!tpm.Submit(command, response) || response.size() < 20) return false;
    keyHandle = Get32(response, 10);
    const uint32_t parameterSize = Get32(response, 14);
    const uint16_t publicSize = Get16(response, 18);
    if (parameterSize < 2u + publicSize || response.size() < 20u + publicSize) {
        std::printf("invalid EK CreatePrimary response\n");
        return false;
    }
    outPublic.assign(response.begin() + 18, response.begin() + 20 + publicSize);
    return true;
}

bool ComputeAkName(const std::vector<uint8_t>& publicBlob, std::vector<uint8_t>& name) {
    if (publicBlob.size() < 4 ||
        Get16(publicBlob, 0) + 2 != publicBlob.size()) {
        return false;
    }
    uint8_t digest[32];
    if (!Sha256Bytes(publicBlob.data() + 2, publicBlob.size() - 2, digest)) return false;
    name.clear();
    Put16(name, kTpmAlgSha256);
    PutBytes(name, digest, sizeof(digest));
    return true;
}

bool StartPolicySession(Tpm& tpm, uint32_t& sessionHandle, std::vector<uint8_t>& nonceTpm) {
    uint8_t nonceCaller[32]{};
    if (!BcryptOk(BCryptGenRandom(
            nullptr, nonceCaller, sizeof(nonceCaller),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        return false;
    }
    std::vector<uint8_t> command;
    Put16(command, kTpmStNoSessions);
    Put32(command, 0);
    Put32(command, kTpmCcStartAuthSession);
    Put32(command, kTpmRhNull);
    Put32(command, kTpmRhNull);
    PutTpm2b(command, nonceCaller, sizeof(nonceCaller));
    PutTpm2b(command, nullptr, 0);
    command.push_back(kTpmSePolicy);
    Put16(command, kTpmAlgNull);
    Put16(command, kTpmAlgSha256);
    PatchCommandSize(command);

    std::vector<uint8_t> response;
    if (!tpm.Submit(command, response) || response.size() < 16) return false;
    sessionHandle = Get32(response, 10);
    const uint16_t nonceSize = Get16(response, 14);
    if (16u + nonceSize > response.size()) return false;
    nonceTpm.assign(response.begin() + 16, response.begin() + 16 + nonceSize);
    return true;
}

bool PolicySecretEndorsement(Tpm& tpm, uint32_t sessionHandle,
                             const std::vector<uint8_t>& nonceTpm) {
    std::vector<uint8_t> command;
    Put16(command, kTpmStSessions);
    Put32(command, 0);
    Put32(command, kTpmCcPolicySecret);
    Put32(command, kTpmRhEndorsement);
    Put32(command, sessionHandle);
    Put32(command, 9);
    Put32(command, kTpmRsPw);
    Put16(command, 0);
    command.push_back(1);
    Put16(command, 0);
    PutTpm2b(command, nonceTpm.data(), nonceTpm.size());
    PutTpm2b(command, nullptr, 0);
    PutTpm2b(command, nullptr, 0);
    Put32(command, 0);
    PatchCommandSize(command);
    std::vector<uint8_t> response;
    return tpm.Submit(command, response);
}

bool FlushContext(Tpm& tpm, uint32_t handle);

bool ActivateCredential(Tpm& tpm, uint32_t akHandle, uint32_t ekHandle,
                        const std::vector<uint8_t>& credentialBlob,
                        const std::vector<uint8_t>& encryptedSecret,
                        std::vector<uint8_t>& certInfo) {
    uint32_t sessionHandle = 0;
    std::vector<uint8_t> nonceTpm;
    if (!StartPolicySession(tpm, sessionHandle, nonceTpm)) {
        std::printf("StartPolicySession failed\n");
        return false;
    }
    bool ok = PolicySecretEndorsement(tpm, sessionHandle, nonceTpm);
    if (ok) {
        std::vector<uint8_t> command;
        Put16(command, kTpmStSessions);
        Put32(command, 0);
        Put32(command, kTpmCcActivateCredential);
        Put32(command, akHandle);
        Put32(command, ekHandle);
        Put32(command, 18);
        Put32(command, kTpmRsPw);
        Put16(command, 0);
        command.push_back(1);
        Put16(command, 0);
        Put32(command, sessionHandle);
        Put16(command, 0);
        command.push_back(1);
        Put16(command, 0);
        PutBytes(command, credentialBlob.data(), credentialBlob.size());
        PutBytes(command, encryptedSecret.data(), encryptedSecret.size());
        PatchCommandSize(command);

        std::vector<uint8_t> response;
        ok = tpm.Submit(command, response);
        if (ok) {
            if (response.size() < 18) {
                ok = false;
            } else {
                const uint32_t parameterSize = Get32(response, 10);
                const uint16_t certSize = Get16(response, 14);
                if (14u + 2u + certSize > 14u + parameterSize ||
                    response.size() < 16u + certSize) {
                    ok = false;
                } else {
                    certInfo.assign(response.begin() + 16,
                                    response.begin() + 16 + certSize);
                    ok = true;
                }
            }
        }
    }
    FlushContext(tpm, sessionHandle);
    return ok;
}

bool FlushContext(Tpm& tpm, uint32_t handle) {
    std::vector<uint8_t> command;
    Put16(command, kTpmStNoSessions);
    Put32(command, 0);
    Put32(command, kTpmCcFlushContext);
    Put32(command, handle);
    PatchCommandSize(command);
    std::vector<uint8_t> response;
    return tpm.Submit(command, response);
}

bool ReadPcrs(Tpm& tpm, std::vector<std::vector<uint8_t>>& pcrs) {
    pcrs.clear();
    for (int block = 0; block < 3; block++) {
        std::vector<uint8_t> command;
        Put16(command, kTpmStNoSessions);
        Put32(command, 0);
        Put32(command, kTpmCcPcrRead);
        Put32(command, 1);
        Put16(command, kTpmAlgSha256);
        command.push_back(3);
        uint8_t selection[3]{};
        selection[block] = 0xff;
        PutBytes(command, selection, sizeof(selection));
        PatchCommandSize(command);

        std::vector<uint8_t> response;
        if (!tpm.Submit(command, response)) return false;
        size_t offset = 10;
        if (offset + 8 > response.size()) {
            std::printf("PCR read response is short: %zu\n", response.size());
            return false;
        }
        offset += 4;
        const uint32_t selectionCount = Get32(response, offset);
        offset += 4;
        if (selectionCount != 1 || offset + 4 > response.size()) {
            std::printf("PCR read selection count is %u\n", selectionCount);
            return false;
        }
        offset += 2;
        const uint8_t selectionSize = response[offset++];
        if (selectionSize != 3 || offset + selectionSize + 4 > response.size()) {
            std::printf("PCR read selection size is %u\n", selectionSize);
            return false;
        }
        offset += selectionSize;
        const uint32_t digestCount = Get32(response, offset);
        offset += 4;
        if (digestCount != 8 || offset + digestCount * 34 > response.size()) {
            std::printf("PCR read digest count is %u, response %zu bytes\n",
                        digestCount, response.size());
            return false;
        }
        for (uint32_t index = 0; index < digestCount; index++) {
            const uint16_t digestSize = Get16(response, offset);
            offset += 2;
            if (digestSize != 32 || offset + digestSize > response.size()) {
                std::printf("PCR digest size is %u\n", digestSize);
                return false;
            }
            pcrs.emplace_back(response.begin() + offset, response.begin() + offset + digestSize);
            offset += 32;
        }
    }
    return pcrs.size() == 24;
}

bool GetTcgLog(UINT32 type, std::vector<uint8_t>& log, TBS_RESULT& error) {
    size_t capacity = 1024 * 1024;
    error = TBS_SUCCESS;
    for (int attempt = 0; attempt < 4; attempt++, capacity *= 2) {
        log.resize(capacity);
        UINT32 length = static_cast<UINT32>(capacity);
        const TBS_RESULT result = Tbsi_Get_TCG_Log_Ex(
            type, log.data(), &length);
        if (result == TBS_SUCCESS) {
            log.resize(length);
            return true;
        }
        error = result;
    }
    log.clear();
    return false;
}

bool Quote(Tpm& tpm, uint32_t keyHandle, const std::vector<uint8_t>& qualifyingData,
           std::vector<uint8_t>& quote, std::vector<uint8_t>& signature) {
    std::vector<uint8_t> command;
    Put16(command, kTpmStSessions);
    Put32(command, 0);
    Put32(command, kTpmCcQuote);
    Put32(command, keyHandle);
    Put32(command, 9);
    Put32(command, kTpmRsPw);
    Put16(command, 0);
    command.push_back(0);
    Put16(command, 0);

    PutTpm2b(command, qualifyingData.data(), qualifyingData.size());
    Put16(command, kTpmAlgRsassa);
    Put16(command, kTpmAlgSha256);
    Put32(command, 1);
    Put16(command, kTpmAlgSha256);
    command.push_back(3);
    PutBytes(command, "\xff\xff\xff", 3);
    PatchCommandSize(command);

    std::vector<uint8_t> response;
    if (!tpm.Submit(command, response) || response.size() < 16) return false;
    const uint32_t parameterSize = Get32(response, 10);
    if (14u + parameterSize > response.size()) return false;
    size_t offset = 14;
    const uint16_t quoteSize = Get16(response, offset);
    if (offset + 2u + quoteSize > 14u + parameterSize) return false;
    quote.assign(response.begin() + offset, response.begin() + offset + 2 + quoteSize);
    offset += 2 + quoteSize;
    signature.assign(response.begin() + offset,
                     response.begin() + 14 + parameterSize);
    return signature.size() >= 8;
}

struct Module {
    uint64_t imageBase;
    uint32_t imageSize;
    std::string path;
};

bool ReadModules(HANDLE device, std::vector<Module>& modules) {
    modules.clear();
    for (ULONG index = 0; index < 4096; index++) {
        AC_MODULE_INFO info{};
        DWORD bytes = 0;
        if (!DeviceIoControl(device, IOCTL_AC_GET_MODULE_INFO,
                             &index, sizeof(index), &info, sizeof(info),
                             &bytes, nullptr)) {
            return GetLastError() == ERROR_NOT_FOUND;
        }
        modules.push_back({info.ImageBase, info.ImageSize, info.FullPathName});
    }
    return false;
}

bool ComputeModuleInventory(const std::vector<Module>& modules, uint8_t output[32]) {
    Sha256 hash;
    for (const Module& module : modules) {
        const uint16_t pathLength = static_cast<uint16_t>(module.path.size());
        const uint64_t base = module.imageBase;
        const uint32_t size = module.imageSize;
        if (!hash.Update(&pathLength, sizeof(pathLength)) ||
            !hash.Update(module.path.data(), module.path.size()) ||
            !hash.Update(&base, sizeof(base)) ||
            !hash.Update(&size, sizeof(size))) {
            return false;
        }
    }
    return hash.Finish(output);
}

std::string UtcTime() {
    SYSTEMTIME time{};
    GetSystemTime(&time);
    char text[32];
    std::snprintf(text, sizeof(text), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  time.wYear, time.wMonth, time.wDay,
                  time.wHour, time.wMinute, time.wSecond);
    return text;
}

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0);
    std::wstring output(size, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        output.data(), size);
    return output;
}

std::string WideToUtf8(const wchar_t* text) {
    if (!text || !*text) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0,
                                        nullptr, nullptr);
    if (size <= 1) return {};
    std::string output(static_cast<size_t>(size - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, output.data(), size - 1,
                        nullptr, nullptr);
    return output;
}

std::wstring ReadTrimmedUtf8File(const std::wstring& path) {
    std::vector<uint8_t> bytes;
    if (!ReadFileBytes(path, bytes)) return {};
    std::string text(bytes.begin(), bytes.end());
    while (!text.empty() &&
           (text.back() == '\r' || text.back() == '\n' ||
            text.back() == ' ' || text.back() == '\t')) {
        text.pop_back();
    }
    return Utf8ToWide(text);
}

bool OpenOrCreateAttestationRequestKey(
    NCRYPT_PROV_HANDLE provider, NCRYPT_KEY_HANDLE& key) {
    const DWORD openFlags = NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG;
    SECURITY_STATUS status = NCryptOpenKey(
        provider, &key, kAzureAttestationRequestKeyName, 0, openFlags);
    if (status >= 0) return true;

    status = NCryptCreatePersistedKey(
        provider, &key, BCRYPT_RSA_ALGORITHM,
        kAzureAttestationRequestKeyName, 0, NCRYPT_MACHINE_KEY_FLAG);
    if (status == NTE_EXISTS) {
        return NCryptOpenKey(
            provider, &key, kAzureAttestationRequestKeyName, 0,
            openFlags) >= 0;
    }
    if (status < 0) return false;

    DWORD keyLength = 2048;
    DWORD keyUsage = NCRYPT_ALLOW_SIGNING_FLAG;
    status = NCryptSetProperty(
        key, NCRYPT_LENGTH_PROPERTY,
        reinterpret_cast<PUCHAR>(&keyLength), sizeof(keyLength), 0);
    if (status >= 0) {
        status = NCryptSetProperty(
            key, NCRYPT_KEY_USAGE_PROPERTY,
            reinterpret_cast<PUCHAR>(&keyUsage), sizeof(keyUsage), 0);
    }
    if (status >= 0) status = NCryptFinalizeKey(key, 0);
    if (status < 0) {
        NCryptFreeObject(key);
        key = 0;
        return false;
    }
    return true;
}

std::wstring GetProvisionedAikKeyName() {
    std::wstring aikKeyName = ReadTrimmedUtf8File(
        L"C:\\ProgramData\\AcDemo\\aik-key.txt");
    if (!aikKeyName.empty()) return aikKeyName;

    DWORD length = GetEnvironmentVariableW(
        L"ACRA_AIK_KEY_NAME", nullptr, 0);
    if (length > 1) {
        std::wstring value(length, L'\0');
        GetEnvironmentVariableW(L"ACRA_AIK_KEY_NAME", value.data(), length);
        value.resize(length - 1);
        return value;
    }
    return {};
}

bool AcquireAzureAttestationToken(
    const std::string& proxyUrl,
    const std::vector<uint8_t>& proxyNonce,
    const std::vector<uint8_t>& relyingPartyData,
    std::string& token,
    std::string& error) {
    token.clear();
    error.clear();
    if (proxyUrl.empty() || proxyNonce.empty() || relyingPartyData.empty()) {
        error = "Azure Attestation proxy URL or relying-party nonce is missing";
        return false;
    }

    std::wstring aikKeyName = GetProvisionedAikKeyName();
    if (aikKeyName.empty()) {
        error = "TPM AIK key name is not provisioned";
        return false;
    }
    NCRYPT_PROV_HANDLE aikProvider = 0;
    NCRYPT_KEY_HANDLE aikKey = 0;
    NCRYPT_KEY_HANDLE requestKey = 0;
    att_session_handle session = 0;
    bool success = false;
    SECURITY_STATUS status = NCryptOpenStorageProvider(
        &aikProvider, MS_PLATFORM_CRYPTO_PROVIDER, 0);
    if (status < 0) {
        error = "cannot open Microsoft Platform Crypto Provider";
        goto cleanup;
    }
    status = NCryptOpenKey(
        aikProvider, &aikKey, aikKeyName.c_str(), 0,
        NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG);
    if (status < 0) {
        error = "cannot open machine TPM AIK key " +
            WideToUtf8(aikKeyName.c_str());
        goto cleanup;
    }
    if (!OpenOrCreateAttestationRequestKey(
            aikProvider, requestKey)) {
        error = "cannot open or create TPM attestation request key";
        goto cleanup;
    }

    {
        att_tpm_aik aik = ATT_TPM_AIK_NCRYPT(aikKey);
        att_tpm_key request = ATT_TPM_KEY_NCRYPT(requestKey);
        att_session_params_tpm parameters{};
        parameters.relying_party_nonce = relyingPartyData.data();
        parameters.relying_party_nonce_size = relyingPartyData.size();
        parameters.relying_party_unique_id = "https://volqubit.com/acdemo";
        parameters.aik = &aik;
        parameters.request_key = &request;

        att_result result = att_create_session(
            ATT_SESSION_TYPE_TPM, &parameters, &session);
        if (result != ATT_OK) {
            error = std::string("att_create_session failed: ") +
                att_fmt_err_str_get(result);
            goto cleanup;
        }

        std::vector<uint8_t> serviceResponse;
        bool complete = false;
        for (int round = 0; round < 8 && !complete; round++) {
            uint8_t* sdkOutput = nullptr;
            size_t sdkOutputSize = 0;
            result = att_attest(
                session,
                serviceResponse.empty() ? nullptr : serviceResponse.data(),
                serviceResponse.size(),
                &sdkOutput, &sdkOutputSize, &complete);
            if (result != ATT_OK) {
                error = std::string("att_attest failed: ") +
                    att_fmt_err_str_get(result);
                goto cleanup;
            }
            if (complete) {
                if (sdkOutput) att_free_buffer(sdkOutput);
                break;
            }
            if (!sdkOutput || sdkOutputSize == 0) {
                error = "att_attest produced an empty protocol message";
                goto cleanup;
            }

            std::vector<uint8_t> protocolOutput(
                sdkOutput, sdkOutput + sdkOutputSize);
            att_free_buffer(sdkOutput);
            sdkOutput = nullptr;
            const std::string encoded = Base64UrlEncode(protocolOutput);
            const std::string requestBody =
                "{\"data\":\"" + encoded + "\",\"proxyNonce\":\"" +
                Hex(proxyNonce.data(), proxyNonce.size()) + "\"}";
            std::string httpResponse;
            DWORD httpStatus = 0;
            const std::wstring url = Utf8ToWide(proxyUrl);
            if (!HttpPost(url, requestBody, httpResponse, httpStatus)) {
                error = "Azure Attestation proxy request failed";
                goto cleanup;
            }
            if (httpStatus != 200) {
                error = "Azure Attestation proxy returned HTTP " +
                    std::to_string(httpStatus) + ": " + httpResponse;
                goto cleanup;
            }
            const std::string responseData =
                ExtractJsonString(httpResponse, "data");
            if (responseData.empty() ||
                !Base64UrlDecode(responseData, serviceResponse)) {
                error = "Azure Attestation response has no protocol data";
                goto cleanup;
            }
        }
        if (!complete) {
            error = "Azure Attestation protocol did not complete";
            goto cleanup;
        }

        uint8_t* report = nullptr;
        size_t reportSize = 0;
        result = att_get_report(session, &report, &reportSize);
        if (result != ATT_OK || !report || reportSize == 0) {
            error = std::string("att_get_report failed: ") +
                att_fmt_err_str_get(result);
            if (report) att_free_buffer(report);
            goto cleanup;
        }
        token.assign(reinterpret_cast<char*>(report), reportSize);
        att_free_buffer(report);
        success = true;
    }

cleanup:
    if (session) att_close_session(session);
    if (requestKey) NCryptFreeObject(requestKey);
    if (aikKey) NCryptFreeObject(aikKey);
    if (aikProvider) NCryptFreeObject(aikProvider);
    return success;
}

bool WriteUtf8File(const std::wstring& path, const std::string& data) {
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = data.size() <= MAXDWORD &&
        WriteFile(file, data.data(), static_cast<DWORD>(data.size()),
                  &written, nullptr) &&
        written == data.size();
    FlushFileBuffers(file);
    CloseHandle(file);
    return ok;
}

int AzureAttestProbe(const std::string& endpoint,
                     const std::string& nonceHex,
                     const std::wstring& tokenPath) {
    std::vector<uint8_t> nonce;
    if (nonceHex.empty()) {
        nonce.resize(32);
        if (!BcryptOk(BCryptGenRandom(
                nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            std::printf("BCryptGenRandom failed\n");
            return 1;
        }
    } else if (!FromHex(nonceHex, nonce) || nonce.empty()) {
        std::printf("invalid nonce\n");
        return 1;
    }

    std::string token;
    std::string error;
    if (!AcquireAzureAttestationToken(endpoint, nonce, nonce, token, error)) {
        std::printf("Azure Attestation failed: %s\n", error.c_str());
        return 1;
    }
    if (!tokenPath.empty()) {
        if (!WriteUtf8File(tokenPath, token)) {
            std::printf("cannot write token file\n");
            return 1;
        }
        std::printf("Azure Attestation token written: %zu bytes\n", token.size());
    } else {
        std::printf("%s\n", token.c_str());
    }
    return 0;
}

int Enroll(const std::string& baseUrl, const std::string& deviceId,
           const std::string& token) {
    std::string response;
    DWORD status = 0;
    const std::string challengeRequest =
        "{\"deviceId\":\"" + JsonEscape(deviceId) +
        "\",\"token\":\"" + JsonEscape(token) + "\"}";
    if (!HttpPost(Utf8ToWide(baseUrl + "/enroll/challenge"),
                  challengeRequest, response, status)) {
        return 1;
    }
    if (status != 200) {
        std::printf("%s\n", response.c_str());
        return 1;
    }
    const std::string nonceHex = ExtractJsonString(response, "nonce");
    const std::string proxyPath = ExtractJsonString(response, "proxyPath");
    std::vector<uint8_t> nonce;
    if (!FromHex(nonceHex, nonce) || nonce.size() != 32 || proxyPath.empty()) {
        std::printf("malformed Azure enrollment challenge: %s\n", response.c_str());
        return 1;
    }
    std::string azureToken;
    std::string azureError;
    if (!AcquireAzureAttestationToken(
            baseUrl + proxyPath, nonce, nonce, azureToken, azureError)) {
        std::printf("Azure enrollment attestation failed: %s\n",
                    azureError.c_str());
        return 1;
    }
    const std::string body =
        "{\"deviceId\":\"" + JsonEscape(deviceId) +
        "\",\"token\":\"" + JsonEscape(token) +
        "\",\"nonce\":\"" + nonceHex +
        "\",\"azureAttestationToken\":\"" + JsonEscape(azureToken) + "\"}";
    if (!HttpPost(Utf8ToWide(baseUrl + "/enroll"), body, response, status)) {
        return 1;
    }
    std::printf("%s\n", response.c_str());
    return status == 200 ? 0 : 1;
}

int Verify(const std::string& baseUrl, const std::string& deviceId,
           const std::wstring& driverPath) {
    std::string response;
    DWORD status = 0;
    if (!HttpPost(Utf8ToWide(baseUrl + "/challenge"),
                  "{\"deviceId\":\"" + JsonEscape(deviceId) + "\"}",
                  response, status) || status != 200) {
        std::printf("challenge failed (%lu): %s\n", status, response.c_str());
        return 1;
    }
    const std::string nonceHex = ExtractJsonString(response, "nonce");
    std::vector<uint8_t> nonce;
    if (!FromHex(nonceHex, nonce) || nonce.size() != 32) {
        std::printf("malformed challenge: %s\n", response.c_str());
        return 1;
    }
    const std::string azureProxyPath =
        ExtractJsonString(response, "proxyPath");
    const std::string credentialBase64 = ExtractJsonString(response, "credentialBlob");
    const std::string encryptedSecretBase64 = ExtractJsonString(response, "encryptedSecret");
    const bool activationRequired = !credentialBase64.empty() || !encryptedSecretBase64.empty();
    const bool azureMode = !azureProxyPath.empty();
    if (azureMode && activationRequired) {
        std::printf("Azure challenge unexpectedly requires AK activation\n");
        return 1;
    }
    std::vector<uint8_t> credentialBlob;
    std::vector<uint8_t> encryptedSecret;
    if (activationRequired &&
        (!Base64Decode(credentialBase64, credentialBlob) ||
         !Base64Decode(encryptedSecretBase64, encryptedSecret))) {
        std::printf("malformed activation challenge\n");
        return 1;
    }

    AC_POSTURE posture{};
    std::vector<Module> modules;
    bool diagnosticsAvailable = false;
    DWORD bytes = 0;
    HANDLE device = CreateFileW(AC_USER_PATH, GENERIC_READ | GENERIC_WRITE, 0,
                                nullptr, OPEN_EXISTING, 0, nullptr);
    if (device != INVALID_HANDLE_VALUE) {
        const bool havePosture = DeviceIoControl(
            device, IOCTL_AC_GET_POSTURE, nullptr, 0,
            &posture, sizeof(posture), &bytes, nullptr) != FALSE;
        const bool haveModules = havePosture && ReadModules(device, modules);
        CloseHandle(device);
        diagnosticsAvailable = havePosture && haveModules;
    }
    if (diagnosticsAvailable) {
        uint8_t moduleDigest[32];
        diagnosticsAvailable = ComputeModuleInventory(modules, moduleDigest) &&
            posture.ModuleCount == modules.size() &&
            std::memcmp(posture.ModuleInventorySha256, moduleDigest, 32) == 0;
    }
    if (!diagnosticsAvailable) {
        std::printf("kernel diagnostics unavailable; continuing with TPM evidence\n");
        modules.clear();
    }

    Tpm tpm;
    if (!tpm.Open()) return 1;
    uint32_t keyHandle = 0;
    auto flushAk = [&]() {
        if (keyHandle) {
            FlushContext(tpm, keyHandle);
            keyHandle = 0;
        }
    };
    if (!azureMode) {
        std::vector<uint8_t> akPublic;
        if (!CreatePrimaryAk(tpm, keyHandle, akPublic)) {
            std::printf("CreatePrimaryAk failed during verify\n");
            return 1;
        }
    }
    std::vector<uint8_t> activationResult;
    if (!azureMode && activationRequired) {
        uint32_t ekHandle = 0;
        std::vector<uint8_t> ekPublic;
        if (!CreatePrimaryEk(tpm, ekHandle, ekPublic)) {
            std::printf("CreatePrimaryEk failed during verify\n");
            flushAk();
            return 1;
        }
        if (!ActivateCredential(tpm, keyHandle, ekHandle,
                                credentialBlob, encryptedSecret, activationResult)) {
            std::printf("TPM2_ActivateCredential failed during verify\n");
            FlushContext(tpm, ekHandle);
            flushAk();
            return 1;
        }
        FlushContext(tpm, ekHandle);
    }

    std::vector<std::vector<uint8_t>> pcrs;
    if (!ReadPcrs(tpm, pcrs)) {
        std::printf("ReadPcrs failed\n");
        flushAk();
        return 1;
    }
    std::vector<uint8_t> eventLog;
    TBS_RESULT srtmStatus = TBS_SUCCESS;
    if (!GetTcgLog(TBS_TCGLOG_SRTM_CURRENT, eventLog, srtmStatus)) {
        std::printf("Tbsi_Get_TCG_Log_Ex(SRTM_CURRENT) failed: 0x%08X\n", srtmStatus);
        flushAk();
        return 1;
    }
    std::vector<uint8_t> drtmEventLog;
    TBS_RESULT drtmStatus = TBS_SUCCESS;
    const bool drtmAvailable =
        GetTcgLog(TBS_TCGLOG_DRTM_CURRENT, drtmEventLog, drtmStatus);
    if (!drtmAvailable) {
        std::printf("DRTM event log unavailable: 0x%08X\n", drtmStatus);
    }

    uint8_t pcrDigest[32], logDigest[32], drtmLogDigest[32]{}, reportDigest[32];
    Sha256 pcrHash;
    for (const auto& pcr : pcrs) {
        if (!pcrHash.Update(pcr.data(), pcr.size())) return 1;
    }
    if (!pcrHash.Finish(pcrDigest) ||
        !Sha256Bytes(eventLog.data(), eventLog.size(), logDigest) ||
        (drtmAvailable &&
         !Sha256Bytes(drtmEventLog.data(), drtmEventLog.size(), drtmLogDigest))) return 1;

    wchar_t agentPath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, agentPath, static_cast<DWORD>(std::size(agentPath)));
    uint8_t driverFileDigest[32], agentFileDigest[32];
    const bool driverHashAvailable = HashFile(driverPath.c_str(), driverFileDigest) != FALSE;
    if (!HashFile(agentPath, agentFileDigest)) {
        std::printf("cannot hash agent file\n");
        flushAk();
        return 1;
    }

    std::string report = "{";
    report += "\"version\":4";
    report += ",\"deviceId\":\"" + JsonEscape(deviceId) + "\"";
    report += ",\"nonce\":\"" + nonceHex + "\"";
    report += ",\"collectedAt\":\"" + UtcTime() + "\"";
    if (diagnosticsAvailable) {
        report += ",\"posture\":{\"flags\":" + std::to_string(posture.Flags) +
            ",\"codeIntegrityOptions\":" + std::to_string(posture.CodeIntegrityOptions) +
            ",\"queryStatus\":" + std::to_string(posture.QueryStatus) +
            ",\"moduleCount\":" + std::to_string(posture.ModuleCount) +
            ",\"moduleInventorySha256\":\"" +
            Hex(posture.ModuleInventorySha256, 32) + "\"}";
    } else {
        report += ",\"posture\":null";
    }
    report += ",\"pcrDigestSha256\":\"" + Hex(pcrDigest, 32) + "\"";
    report += ",\"tcgLogSha256\":\"" + Hex(logDigest, 32) + "\"";
    report += ",\"tcgLogBytes\":" + std::to_string(eventLog.size());
    report += ",\"drtmLogAvailable\":";
    report += drtmAvailable ? "true" : "false";
    report += ",\"drtmLogSha256\":\"";
    if (drtmAvailable) report += Hex(drtmLogDigest, 32);
    report += "\",\"drtmLogBytes\":" + std::to_string(drtmEventLog.size());
    report += ",\"drtmTbsStatus\":" + std::to_string(drtmStatus);
    if (driverHashAvailable) {
        report += ",\"driver\":{\"name\":\"acdrv.sys\",\"version\":\"2.0\",\"sha256\":\"" +
            Hex(driverFileDigest, 32) + "\"}";
    } else {
        report += ",\"driver\":null";
    }
    report += ",\"agent\":{\"name\":\"acra.exe\",\"version\":\"1.2\",\"sha256\":\"" +
        Hex(agentFileDigest, 32) + "\"}";
    report += "}";
    if (!Sha256Bytes(report.data(), report.size(), reportDigest)) return 1;

    std::string azureAttestationToken;
    if (!azureProxyPath.empty()) {
        std::vector<uint8_t> relyingPartyData = nonce;
        relyingPartyData.insert(
            relyingPartyData.end(), reportDigest, reportDigest + 32);
        std::string azureError;
        if (!AcquireAzureAttestationToken(
                baseUrl + azureProxyPath, nonce, relyingPartyData,
                azureAttestationToken, azureError)) {
            flushAk();
            std::printf("Azure Attestation failed: %s\n", azureError.c_str());
            return 1;
        }
    }

    std::vector<uint8_t> quote, signature;
    if (!azureMode) {
        std::vector<uint8_t> qualifying;
        PutBytes(qualifying, nonce.data(), nonce.size());
        PutBytes(qualifying, reportDigest, 32);
        if (!Quote(tpm, keyHandle, qualifying, quote, signature)) {
            flushAk();
            return 1;
        }
    }
    flushAk();

    std::string reportBase64, quoteBase64, signatureBase64, logBase64,
        drtmLogBase64, activationResultBase64;
    if (!Base64Encode(std::vector<uint8_t>(report.begin(), report.end()), reportBase64) ||
        !Base64Encode(eventLog, logBase64) ||
        (drtmAvailable && !Base64Encode(drtmEventLog, drtmLogBase64)) ||
        (activationRequired && !Base64Encode(activationResult, activationResultBase64))) return 1;
    if (!azureMode &&
        (!Base64Encode(quote, quoteBase64) ||
         !Base64Encode(signature, signatureBase64))) return 1;

    std::string body = "{\"deviceId\":\"" + JsonEscape(deviceId) +
        "\",\"nonce\":\"" + nonceHex +
        "\",\"report\":\"" + reportBase64 +
        "\",\"reportSha256\":\"" + Hex(reportDigest, 32) +
        "\"";
    if (!azureMode) {
        body += ",\"quote\":\"" + quoteBase64 +
            "\",\"signature\":\"" + signatureBase64 + "\"";
    }
    body += ",\"eventLog\":\"" + logBase64 + "\",\"pcrValues\":{";
    for (size_t index = 0; index < pcrs.size(); index++) {
        if (index) body += ",";
        body += "\"" + std::to_string(index) + "\":\"" +
            Hex(pcrs[index].data(), pcrs[index].size()) + "\"";
    }
    body += "},\"modules\":[";
    for (size_t index = 0; index < modules.size(); index++) {
        if (index) body += ",";
        char base[32];
        std::snprintf(base, sizeof(base), "%016llx",
                      static_cast<unsigned long long>(modules[index].imageBase));
        body += "{\"imageBase\":\"" + std::string(base) +
            "\",\"imageSize\":" + std::to_string(modules[index].imageSize) +
            ",\"path\":\"" + JsonEscape(modules[index].path) + "\"}";
    }
    body += "]}";
    if (drtmAvailable) {
        body.insert(body.size() - 1, ",\"drtmEventLog\":\"" +
                    drtmLogBase64 + "\"");
    }
    if (activationRequired) {
        body.insert(body.size() - 1, ",\"activationResult\":\"" +
                    activationResultBase64 + "\"");
    }
    if (!azureAttestationToken.empty()) {
        body.insert(body.size() - 1, ",\"azureAttestationToken\":\"" +
                    JsonEscape(azureAttestationToken) + "\"");
    }

    if (!HttpPost(Utf8ToWide(baseUrl + "/verify"), body, response, status)) return 1;
    std::printf("%s\n", response.c_str());
    return status == 200 ? 0 : 2;
}

int ActivationTest(const std::string& baseUrl, const std::string& deviceId, bool wrongAk) {
    std::string response;
    DWORD status = 0;
    if (!HttpPost(Utf8ToWide(baseUrl + "/challenge"),
                  "{\"deviceId\":\"" + JsonEscape(deviceId) + "\"}",
                  response, status) || status != 200) {
        std::printf("challenge failed (%lu): %s\n", status, response.c_str());
        return 1;
    }
    const std::string nonceHex = ExtractJsonString(response, "nonce");
    const std::string credentialBase64 = ExtractJsonString(response, "credentialBlob");
    const std::string encryptedSecretBase64 = ExtractJsonString(response, "encryptedSecret");
    std::vector<uint8_t> credentialBlob;
    std::vector<uint8_t> encryptedSecret;
    if (nonceHex.size() != 64 ||
        !Base64Decode(credentialBase64, credentialBlob) ||
        !Base64Decode(encryptedSecretBase64, encryptedSecret)) {
        std::printf("challenge does not contain an activation challenge\n");
        return 1;
    }

    Tpm tpm;
    if (!tpm.Open()) return 1;
    uint32_t akHandle = 0, ekHandle = 0;
    std::vector<uint8_t> akPublic, ekPublic;
    if (!CreatePrimaryAk(tpm, akHandle, akPublic, wrongAk ? 0x0016 : kTpmAlgRsassa)) return 1;
    if (!CreatePrimaryEk(tpm, ekHandle, ekPublic)) {
        FlushContext(tpm, akHandle);
        return 1;
    }
    std::vector<uint8_t> certInfo;
    const bool activated = ActivateCredential(
        tpm, akHandle, ekHandle, credentialBlob, encryptedSecret, certInfo);
    FlushContext(tpm, ekHandle);
    FlushContext(tpm, akHandle);
    if (!activated) {
        std::printf("TPM2_ActivateCredential failed\n");
        return 1;
    }
    std::string resultBase64;
    if (!Base64Encode(certInfo, resultBase64)) return 1;
    const std::string body = "{\"deviceId\":\"" + JsonEscape(deviceId) +
        "\",\"nonce\":\"" + nonceHex +
        "\",\"result\":\"" + resultBase64 + "\"}";
    if (!HttpPost(Utf8ToWide(baseUrl + "/activation/verify"),
                  body, response, status)) return 1;
    std::printf("%s\n", response.c_str());
    return status == 200 ? 0 : 2;
}

int TcgProbe() {
    const struct {
        UINT32 type;
        const char* name;
        bool required;
    } kinds[] = {
        {TBS_TCGLOG_SRTM_CURRENT, "SRTM_CURRENT", true},
        {TBS_TCGLOG_DRTM_CURRENT, "DRTM_CURRENT", false},
    };
    for (const auto& kind : kinds) {
        std::vector<uint8_t> log;
        TBS_RESULT status = TBS_SUCCESS;
        if (!GetTcgLog(kind.type, log, status)) {
            std::printf("%s: unavailable (0x%08X)\n", kind.name, status);
            if (kind.required) return 1;
            continue;
        }
        uint8_t digest[32]{};
        if (!Sha256Bytes(log.data(), log.size(), digest)) return 1;
        std::printf("%s: %zu bytes sha256=%s\n", kind.name, log.size(),
                    Hex(digest, 32).c_str());
    }
    return 0;
}

int BaselineProbe(const std::wstring& outputPath) {
    Tpm tpm;
    if (!tpm.Open()) return 1;
    std::vector<std::vector<uint8_t>> pcrs;
    if (!ReadPcrs(tpm, pcrs)) {
        std::printf("ReadPcrs failed\n");
        return 1;
    }
    std::vector<uint8_t> srtmLog;
    TBS_RESULT srtmStatus = TBS_SUCCESS;
    if (!GetTcgLog(TBS_TCGLOG_SRTM_CURRENT, srtmLog, srtmStatus)) {
        std::printf("SRTM log failed: 0x%08X\n", srtmStatus);
        return 1;
    }
    std::vector<uint8_t> drtmLog;
    TBS_RESULT drtmStatus = TBS_SUCCESS;
    const bool drtmAvailable =
        GetTcgLog(TBS_TCGLOG_DRTM_CURRENT, drtmLog, drtmStatus);
    uint8_t srtmDigest[32]{}, drtmDigest[32]{};
    if (!Sha256Bytes(srtmLog.data(), srtmLog.size(), srtmDigest) ||
        (drtmAvailable &&
         !Sha256Bytes(drtmLog.data(), drtmLog.size(), drtmDigest))) {
        return 1;
    }

    std::string json = "{\"capturedAt\":\"" + UtcTime() + "\",\"pcrValues\":{";
    for (size_t index = 0; index < pcrs.size(); index++) {
        if (index) json += ",";
        json += "\"" + std::to_string(index) + "\":\"" +
            Hex(pcrs[index].data(), pcrs[index].size()) + "\"";
    }
    json += "},\"srtmLogSha256\":\"" + Hex(srtmDigest, 32) + "\"";
    json += ",\"drtmAvailable\":";
    json += drtmAvailable ? "true" : "false";
    json += ",\"drtmLogSha256\":\"";
    if (drtmAvailable) json += Hex(drtmDigest, 32);
    json += "\",\"drtmTbsStatus\":" + std::to_string(drtmStatus) + "}\n";

    if (!WriteUtf8File(outputPath, json)) {
        std::printf("cannot write baseline file\n");
        return 1;
    }
    std::printf("baseline written: %ls\n", outputPath.c_str());
    std::printf("SRTM=%s\n", Hex(srtmDigest, 32).c_str());
    if (drtmAvailable) {
        std::printf("DRTM=%s\n", Hex(drtmDigest, 32).c_str());
    } else {
        std::printf("DRTM unavailable: 0x%08X\n", drtmStatus);
    }
    return 0;
}

}

#ifndef ACRA_LIBRARY
int wmain(int argc, wchar_t** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc >= 5 && _wcsicmp(argv[1], L"enroll") == 0) {
        return Enroll(WideToUtf8(argv[2]), WideToUtf8(argv[3]), WideToUtf8(argv[4]));
    }
    if (argc >= 4 && _wcsicmp(argv[1], L"verify") == 0) {
        std::wstring driverPath = L"C:\\acdemo\\bin\\acdrv.sys";
        if (argc >= 5) driverPath = argv[4];
        return Verify(WideToUtf8(argv[2]), WideToUtf8(argv[3]), driverPath);
    }
    if (argc >= 4 && _wcsicmp(argv[1], L"activation-test") == 0) {
        const bool wrongAk = argc >= 5 && _wcsicmp(argv[4], L"--wrong-ak") == 0;
        return ActivationTest(WideToUtf8(argv[2]), WideToUtf8(argv[3]), wrongAk);
    }
    if (argc >= 3 && _wcsicmp(argv[1], L"azure-probe") == 0) {
        const std::string nonce = argc >= 4 ? WideToUtf8(argv[3]) : std::string();
        const std::wstring tokenPath = argc >= 5 ? argv[4] : std::wstring();
        return AzureAttestProbe(WideToUtf8(argv[2]), nonce, tokenPath);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"tcg-probe") == 0) {
        return TcgProbe();
    }
    if (argc >= 3 && _wcsicmp(argv[1], L"baseline") == 0) {
        return BaselineProbe(argv[2]);
    }
    std::printf("usage: acra.exe enroll <url> <deviceId> <token>\n");
    std::printf("       acra.exe verify <url> <deviceId> [driverPath]\n");
    std::printf("       acra.exe activation-test <url> <deviceId> [--wrong-ak]\n");
    std::printf("       acra.exe azure-probe <attestationUrl> [nonceHex] [tokenPath]\n");
    std::printf("       acra.exe tcg-probe\n");
    std::printf("       acra.exe baseline <outputPath>\n");
    return 1;
}
#endif
