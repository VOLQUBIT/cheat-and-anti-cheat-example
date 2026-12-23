// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

#define ACRA_LIBRARY
#include "../agent/acra.cpp"
#undef ACRA_LIBRARY

int wmain(int argc, wchar_t** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc < 4) {
        std::fwprintf(
            stderr,
            L"usage: host-forge.exe <workerUrl> <deviceId> <nonceHex>\n");
        return 2;
    }

    const std::string baseUrl = WideToUtf8(argv[1]);
    const std::string deviceId = WideToUtf8(argv[2]);
    const std::string nonceHex = WideToUtf8(argv[3]);
    std::vector<uint8_t> nonce;
    if (!FromHex(nonceHex, nonce) || nonce.size() != 32) {
        std::printf("invalid nonce\n");
        return 1;
    }

    Tpm tpm;
    if (!tpm.Open()) {
        std::printf("host TPM open failed\n");
        return 1;
    }
    std::vector<std::vector<uint8_t>> pcrs;
    if (!ReadPcrs(tpm, pcrs)) {
        std::printf("ReadPcrs failed\n");
        return 1;
    }
    std::vector<uint8_t> eventLog;
    TBS_RESULT srtmStatus = TBS_SUCCESS;
    if (!GetTcgLog(TBS_TCGLOG_SRTM_CURRENT, eventLog, srtmStatus)) {
        std::printf("SRTM log failed: 0x%08X\n", srtmStatus);
        return 1;
    }
    std::vector<uint8_t> drtmEventLog;
    TBS_RESULT drtmStatus = TBS_SUCCESS;
    const bool drtmAvailable =
        GetTcgLog(TBS_TCGLOG_DRTM_CURRENT, drtmEventLog, drtmStatus);

    uint8_t pcrDigest[32]{}, logDigest[32]{}, drtmDigest[32]{};
    uint8_t reportDigest[32]{};
    Sha256 pcrHash;
    for (const auto& pcr : pcrs) {
        if (!pcrHash.Update(pcr.data(), pcr.size())) return 1;
    }
    if (!pcrHash.Finish(pcrDigest) ||
        !Sha256Bytes(eventLog.data(), eventLog.size(), logDigest) ||
        (drtmAvailable &&
         !Sha256Bytes(drtmEventLog.data(), drtmEventLog.size(),
                      drtmDigest))) {
        return 1;
    }

    std::string report = "{";
    report += "\"version\":4";
    report += ",\"deviceId\":\"" + JsonEscape(deviceId) + "\"";
    report += ",\"nonce\":\"" + nonceHex + "\"";
    report += ",\"collectedAt\":\"" + UtcTime() + "\"";
    report += ",\"posture\":null";
    report += ",\"pcrDigestSha256\":\"" + Hex(pcrDigest, 32) + "\"";
    report += ",\"tcgLogSha256\":\"" + Hex(logDigest, 32) + "\"";
    report += ",\"tcgLogBytes\":" + std::to_string(eventLog.size());
    report += ",\"drtmLogAvailable\":";
    report += drtmAvailable ? "true" : "false";
    report += ",\"drtmLogSha256\":\"";
    if (drtmAvailable) report += Hex(drtmDigest, 32);
    report += "\",\"drtmLogBytes\":" + std::to_string(drtmEventLog.size());
    report += ",\"drtmTbsStatus\":" + std::to_string(drtmStatus);
    report += ",\"driver\":null";
    report += ",\"agent\":null";
    report += "}";
    if (!Sha256Bytes(report.data(), report.size(), reportDigest)) return 1;

    std::vector<uint8_t> relyingPartyData = nonce;
    relyingPartyData.insert(
        relyingPartyData.end(), reportDigest, reportDigest + 32);
    std::string azureToken;
    std::string azureError;
    if (!AcquireAzureAttestationToken(
            baseUrl + "/azure-attest", nonce, relyingPartyData,
            azureToken, azureError)) {
        std::printf("host Azure Attestation failed: %s\n",
                    azureError.c_str());
        return 1;
    }

    std::string reportBase64, logBase64, drtmLogBase64;
    if (!Base64Encode(
            std::vector<uint8_t>(report.begin(), report.end()),
            reportBase64) ||
        !Base64Encode(eventLog, logBase64) ||
        (drtmAvailable && !Base64Encode(drtmEventLog, drtmLogBase64))) {
        return 1;
    }

    std::string body = "{\"deviceId\":\"" + JsonEscape(deviceId) +
        "\",\"nonce\":\"" + nonceHex +
        "\",\"report\":\"" + reportBase64 +
        "\",\"reportSha256\":\"" + Hex(reportDigest, 32) +
        "\",\"eventLog\":\"" + logBase64 + "\",\"pcrValues\":{";
    for (size_t index = 0; index < pcrs.size(); index++) {
        if (index) body += ",";
        body += "\"" + std::to_string(index) + "\":\"" +
            Hex(pcrs[index].data(), pcrs[index].size()) + "\"";
    }
    body += "},\"modules\":[]";
    if (drtmAvailable) {
        body += ",\"drtmEventLog\":\"" + drtmLogBase64 + "\"";
    }
    body += ",\"azureAttestationToken\":\"" +
        JsonEscape(azureToken) + "\"}";

    std::string response;
    DWORD status = 0;
    if (!HttpPost(Utf8ToWide(baseUrl + "/verify"), body, response, status)) {
        std::printf("host /verify request failed\n");
        return 1;
    }
    const bool allow =
        status == 200 &&
        response.find("\"result\":\"allow\"") != std::string::npos;
    std::printf("host-forge status=%lu result=%s\n",
                status, allow ? "allow" : "deny");
    if (!allow) std::printf("%s\n", response.c_str());
    return allow ? 0 : 2;
}
