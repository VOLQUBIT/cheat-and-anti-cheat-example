// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

function isHex(value, length) {
  return typeof value === 'string' &&
    new RegExp('^[0-9a-f]{' + length + '}$').test(value);
}

export function normalizeSecureBootPolicy(policy) {
  if (policy === null || policy === undefined) return null;
  const pcr = policy.pcr ?? 7;
  const allowedSha256 = policy.allowedSha256;
  if (!Number.isInteger(pcr) || pcr < 0 || pcr > 23) {
    throw new Error('secure-boot policy pcr must be an integer from 0 through 23');
  }
  if (!Array.isArray(allowedSha256) || allowedSha256.length === 0 ||
      allowedSha256.some((value) => !isHex(value, 64))) {
    throw new Error('secure-boot policy needs allowedSha256 entries');
  }
  return {
    pcr,
    allowedSha256: [...new Set(allowedSha256)],
  };
}

export function evaluateSecureBoot(pcrValues, policy, eventSummary) {
  const secureBootVariable = {
    observed: eventSummary?.secureBoot?.observed ?? [],
    enabled: eventSummary?.secureBoot?.enabled ?? null,
  };
  if (secureBootVariable.enabled !== true ||
      secureBootVariable.observed.length === 0 ||
      secureBootVariable.observed.some((value) => value !== true)) {
    return {
      verified: false,
      provenance: 'none',
      secureBootVariable,
      reason: 'UEFI SecureBoot variable is missing or not measured as enabled',
    };
  }
  if (!policy) {
    return {
      verified: false,
      provenance: 'none',
      secureBootVariable,
      reason: 'Secure Boot PCR policy is not configured',
    };
  }
  const value = pcrValues?.[String(policy.pcr)];
  if (!isHex(value, 64)) {
    return {
      verified: false,
      provenance: 'none',
      secureBootVariable,
      reason: 'PCR ' + policy.pcr + ' is missing or malformed',
    };
  }
  const verified = policy.allowedSha256.includes(value);
  return {
    verified,
    provenance: verified ? 'tpm-quote-pcr+uefi-secureboot-variable' : 'none',
    pcr: policy.pcr,
    pcrValueSha256: value,
    secureBootVariable,
    reason: verified
      ? null
      : 'PCR ' + policy.pcr + ' does not match an enrolled Secure Boot enabled value',
  };
}

export function evaluatePostureReport(report, secureBoot, independentProofs = {}) {
  const posture = report?.posture;
  const hasAgentReport = posture !== null && posture !== undefined;
  let flags = 0n;
  let agentSecureBootBit = false;
  let agentFailures = [];
  if (hasAgentReport) {
    if (!Number.isInteger(posture.flags) ||
        !Number.isInteger(posture.codeIntegrityOptions) ||
        !Number.isInteger(posture.queryStatus) ||
        !Number.isInteger(posture.moduleCount) ||
        !isHex(posture.moduleInventorySha256, 64)) {
      throw new Error('malformed kernel posture report');
    }
    flags = BigInt(posture.flags);
    const requiredAgentBits = [2, 6, 7, 11];
    const forbiddenBits = [3, 4, 5];
    if (posture.queryStatus !== 0) agentFailures.push('kernel posture query failed');
    for (const bit of requiredAgentBits) {
      if ((flags & (1n << BigInt(bit))) === 0n) {
        agentFailures.push('required agent posture bit ' + bit + ' is clear');
      }
    }
    for (const bit of forbiddenBits) {
      if ((flags & (1n << BigInt(bit))) !== 0n) {
        agentFailures.push('forbidden agent posture bit ' + bit + ' is set');
      }
    }
    if (posture.moduleCount <= 0) agentFailures.push('no kernel module was observed');
    agentSecureBootBit = (flags & 1n) !== 0n;
    if (agentSecureBootBit !== secureBoot.verified) {
      agentFailures.push('agent Secure Boot bit contradicts the TPM PCR proof');
    }
  }

  const agentSatisfied = hasAgentReport && agentFailures.length === 0;
  if (!secureBoot.verified) {
    throw new Error('Secure Boot is not TPM-attested: ' + secureBoot.reason);
  }
  const requiredProofs = [
    ['vbs', 'VBS'],
    ['hvci', 'HVCI'],
    ['dse', 'DSE'],
    ['dmaProtection', 'DMA Protection'],
    ['testSigningDisabled', 'TestSigning-disabled'],
    ['codeIntegrityDebugDisabled', 'CodeIntegrityDebug-disabled'],
    ['kernelDebuggerDisabled', 'KernelDebugger-disabled'],
    ['bootDebuggingDisabled', 'BootDebugging-disabled'],
    ['notSafeMode', 'normal-boot (not Safe Mode)'],
    ['notWinPE', 'not WinPE'],
    ['flightSigningNotEnabled', 'FlightSigning-disabled'],
  ];
  for (const [key, label] of requiredProofs) {
    if (!independentProofs[key]?.verified) {
      throw new Error(label + ' is not independently attested by TPM measurements');
    }
  }

  return {
    satisfied: true,
    decisionBasis: 'independent-tpm-measurements-only',
    tpmVerified: {
      secureBoot,
    },
    independentlyVerified: Object.fromEntries(
      requiredProofs.map(([key]) => [key, independentProofs[key]])),
    agentReported: hasAgentReport ? {
      present: true,
      independentlyVerified: false,
      flags: posture.flags,
      codeIntegrityOptions: posture.codeIntegrityOptions,
      queryStatus: posture.queryStatus,
      moduleCount: posture.moduleCount,
      moduleInventorySha256: posture.moduleInventorySha256,
      secureBootBit: agentSecureBootBit,
      satisfied: agentSatisfied,
      failures: agentFailures,
      limitation:
        'The report hash is bound to the attestation evidence, but these values are not used for connection eligibility.',
      verificationSources: {
        secureBoot: secureBoot.provenance,
        vbs: independentProofs.vbs.source,
        hvci: independentProofs.hvci.source,
        dse: independentProofs.dse.source,
        dmaProtection: independentProofs.dmaProtection.source,
        testSigningDisabled: independentProofs.testSigningDisabled.source,
        codeIntegrityDebugDisabled: independentProofs.codeIntegrityDebugDisabled.source,
        kernelDebuggerDisabled: independentProofs.kernelDebuggerDisabled.source,
        bootDebuggingDisabled: independentProofs.bootDebuggingDisabled.source,
        notSafeMode: independentProofs.notSafeMode.source,
        notWinPE: independentProofs.notWinPE.source,
        flightSigningNotEnabled: independentProofs.flightSigningNotEnabled.source,
        codeIntegrityOptions: 'agent-diagnostic',
        moduleInventory: 'agent-diagnostic',
      },
    } : {
      present: false,
      independentlyVerified: false,
      satisfied: false,
      failures: ['kernel diagnostics unavailable'],
      verificationSources: {
        secureBoot: secureBoot.provenance,
        vbs: independentProofs.vbs.source,
        hvci: independentProofs.hvci.source,
        dse: independentProofs.dse.source,
        dmaProtection: independentProofs.dmaProtection.source,
        testSigningDisabled: independentProofs.testSigningDisabled.source,
        codeIntegrityDebugDisabled: independentProofs.codeIntegrityDebugDisabled.source,
        kernelDebuggerDisabled: independentProofs.kernelDebuggerDisabled.source,
        bootDebuggingDisabled: independentProofs.bootDebuggingDisabled.source,
        notSafeMode: independentProofs.notSafeMode.source,
        notWinPE: independentProofs.notWinPE.source,
        flightSigningNotEnabled: independentProofs.flightSigningNotEnabled.source,
      },
    },
  };
}
