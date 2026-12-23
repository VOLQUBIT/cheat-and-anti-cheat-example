// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import crypto from 'node:crypto';

const features = [
  'vbs',
  'hvci',
  'dse',
  'dmaProtection',
  'testSigningDisabled',
  'codeIntegrityDebugDisabled',
  'kernelDebuggerDisabled',
  'bootDebuggingDisabled',
  'notSafeMode',
  'notWinPE',
  'flightSigningNotEnabled',
];
const allPcrIndices = Array.from({ length: 24 }, (_, index) => index);
const drtmPcrIndices = [17, 18, 19, 20, 21, 22];

function isHex(value, length) {
  return typeof value === 'string' &&
    new RegExp('^[0-9a-f]{' + length + '}$').test(value);
}

function normalizeHexList(value, label) {
  if (!Array.isArray(value) || value.length === 0 ||
      value.some((entry) => !isHex(entry, 64))) {
    throw new Error(label + ' needs SHA-256 values');
  }
  return [...new Set(value)];
}

function normalizePcrMap(value, indices, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(label + ' is missing or malformed');
  }
  return Object.fromEntries(indices.map((pcr) => [
    String(pcr),
    normalizeHexList(value[String(pcr)], label + ' PCR ' + pcr),
  ]));
}

export const requiredSecurityMeasurementFeatures = [...features];

export function normalizeMeasurementPolicy(policy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw new Error('security measurement policy is missing or malformed');
  }
  const normalized = {};
  for (const feature of features) {
    const section = policy[feature];
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      throw new Error('security measurement policy needs ' + feature);
    }
    const entry = {
      allowedSrtmLogSha256: normalizeHexList(
        section.allowedSrtmLogSha256, feature + ' SRTM log allowlist'),
      allowedPcr: normalizePcrMap(
        section.allowedPcr, allPcrIndices, feature + ' SRTM PCR allowlist'),
    };
    const hasDrtmLogs = section.allowedDrtmLogSha256 !== undefined;
    const hasDrtmPcr = section.allowedDrtmPcr !== undefined;
    if (hasDrtmLogs !== hasDrtmPcr) {
      throw new Error(feature + ' DRTM policy requires both log and PCR allowlists');
    }
    if (hasDrtmLogs) {
      entry.allowedDrtmLogSha256 = normalizeHexList(
        section.allowedDrtmLogSha256, feature + ' DRTM log allowlist');
      entry.allowedDrtmPcr = normalizePcrMap(
        section.allowedDrtmPcr, drtmPcrIndices, feature + ' DRTM PCR allowlist');
    }
    normalized[feature] = entry;
  }
  return normalized;
}

function outsideAllowlist(values, allowed, indices, label) {
  for (const index of indices) {
    if (!allowed[String(index)]?.includes(String(values[String(index)] ?? ''))) {
      return label + ' PCR ' + index + ' is outside the measurement allowlist';
    }
  }
  return null;
}

function observedWbclValues(evidence, field) {
  const values = evidence?.wbcl?.values?.[field];
  return Array.isArray(values) ? values : [];
}

function requireWbclBoolean(evidence, field, expected) {
  const values = observedWbclValues(evidence, field);
  if (values.length === 0) {
    return {
      verified: false,
      reason: field + ' is missing from the measured WBCL TrustBoundary events',
    };
  }
  if (values.some((value) => value !== expected)) {
    return {
      verified: false,
      reason: field + ' has unexpected measured values: ' + JSON.stringify(values),
    };
  }
  return { verified: true, observed: values };
}

function requireWbclInteger(evidence, field, expected) {
  const values = observedWbclValues(evidence, field);
  if (values.length === 0) {
    return {
      verified: false,
      reason: field + ' is missing from the measured WBCL TrustBoundary events',
    };
  }
  if (values.some((value) => value !== expected)) {
    return {
      verified: false,
      reason: field + ' has unexpected measured values: ' + JSON.stringify(values),
    };
  }
  return { verified: true, observed: values };
}

function evaluateWbclFeature(feature, evidence) {
  const result = (check, extra = {}) => check.verified
    ? { verified: true, source: 'tcg-wbcl', observed: check.observed, ...extra }
    : { verified: false, source: 'tcg-wbcl', reason: check.reason, ...extra };

  switch (feature) {
    case 'vbs': {
      const vsm = requireWbclBoolean(evidence, 'vbsVsmRequired', true);
      if (!vsm.verified) return result(vsm);
      const mandatory = observedWbclValues(evidence, 'vbsMandatoryEnforcement');
      if (mandatory.length > 0 && mandatory.some((value) => value !== true)) {
        return result({
          verified: false,
          reason: 'vbsMandatoryEnforcement has unexpected measured values',
        });
      }
      return result(vsm, {
        fields: {
          vbsVsmRequired: vsm.observed,
          vbsMandatoryEnforcement: mandatory,
          vbsMicrosoftBootChainRequired:
            observedWbclValues(evidence, 'vbsMicrosoftBootChainRequired'),
        },
      });
    }
    case 'hvci': {
      const policy = requireWbclInteger(evidence, 'vbsHvciPolicy', 1);
      if (!policy.verified) return result(policy);
      const vsm = requireWbclBoolean(evidence, 'vbsVsmRequired', true);
      if (!vsm.verified) return result(vsm);
      return result(policy, {
        fields: {
          vbsHvciPolicy: policy.observed,
          vbsVsmRequired: vsm.observed,
        },
      });
    }
    case 'dse':
      return result(requireWbclBoolean(evidence, 'codeIntegrity', true));
    case 'dmaProtection': {
      const boot = requireWbclBoolean(
        evidence, 'hypervisorBootDmaProtection', true);
      if (!boot.verified) return result(boot);
      const disabledEvents = evidence?.wbcl?.dmaProtectionDisabledEvents;
      if (!Array.isArray(disabledEvents)) {
        return result({
          verified: false,
          reason: 'WBCL does not contain DMA Protection Disabled event evidence',
        });
      }
      if (disabledEvents.length !== 0) {
        return result({
          verified: false,
          reason: 'firmware measured the DMA Protection Disabled event',
        });
      }
      return result(boot, {
        fields: {
          hypervisorBootDmaProtection: boot.observed,
          dmaProtectionDisabledEvents: disabledEvents,
          hypervisorIommuPolicy:
            observedWbclValues(evidence, 'hypervisorIommuPolicy'),
          vbsIommuRequired: observedWbclValues(evidence, 'vbsIommuRequired'),
        },
      });
    }
    case 'testSigningDisabled':
      return result(requireWbclBoolean(evidence, 'testSigning', false));
    case 'codeIntegrityDebugDisabled': {
      const kernelDebug = requireWbclBoolean(
        evidence, 'osKernelDebug', false);
      if (!kernelDebug.verified) return result(kernelDebug);
      const hypervisorDebug = observedWbclValues(evidence, 'hypervisorDebug');
      if (hypervisorDebug.some((value) => value !== false)) {
        return result({
          verified: false,
          reason: 'hypervisorDebug has unexpected measured values',
        });
      }
      return result(kernelDebug, {
        fields: {
          osKernelDebug: kernelDebug.observed,
          hypervisorDebug,
          source: 'CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED requires an attached kernel debugger; OSKernelDebug=false rules it out',
        },
      });
    }
    case 'kernelDebuggerDisabled':
      return result(requireWbclBoolean(evidence, 'osKernelDebug', false));
    case 'bootDebuggingDisabled':
      return result(requireWbclBoolean(evidence, 'bootDebugging', false));
    case 'notSafeMode':
      return result(requireWbclBoolean(evidence, 'safeMode', false));
    case 'notWinPE':
      return result(requireWbclBoolean(evidence, 'winPe', false));
    case 'flightSigningNotEnabled':
      return result(requireWbclBoolean(evidence, 'flightSigning', false));
    default:
      throw new Error('unknown security measurement feature');
  }
}

export function evaluateMeasurementPolicy(
  feature, evidence, pcrValues, policy,
) {
  if (!features.includes(feature)) {
    throw new Error('unknown security measurement feature');
  }
  const section = policy[feature];
  if (!section) throw new Error('unknown security measurement feature');
  const wbclResult = evaluateWbclFeature(feature, evidence);
  if (!wbclResult.verified) {
    return wbclResult;
  }
  if (!section.allowedSrtmLogSha256.includes(String(evidence?.srtmLogSha256 ?? ''))) {
    return {
      verified: false,
      source: 'tpm-srtm-policy',
      reason: feature + ' SRTM event log is outside the measurement allowlist',
    };
  }
  const srtmPcrFailure = outsideAllowlist(
    pcrValues, section.allowedPcr, allPcrIndices, feature + ' SRTM');
  if (srtmPcrFailure) {
    return { verified: false, source: 'tpm-srtm-policy', reason: srtmPcrFailure };
  }

  let drtmUsed = false;
  if (evidence?.drtmVerified && section.allowedDrtmLogSha256) {
    if (!section.allowedDrtmLogSha256.includes(String(evidence.drtmLogSha256 ?? ''))) {
      return {
        verified: false,
        source: 'tpm-srtm-drtm-policy',
        reason: feature + ' DRTM event log is outside the measurement allowlist',
      };
    }
    const drtmPcrFailure = outsideAllowlist(
      pcrValues, section.allowedDrtmPcr, drtmPcrIndices, feature + ' DRTM');
    if (drtmPcrFailure) {
      return {
        verified: false,
        source: 'tpm-srtm-drtm-policy',
        reason: drtmPcrFailure,
      };
    }
    drtmUsed = true;
  }

  return {
    verified: true,
    source: drtmUsed ? 'tpm-srtm-drtm-wbcl' : 'tpm-srtm-wbcl',
    wbcl: {
      source: wbclResult.source,
      observed: wbclResult.observed,
      fields: wbclResult.fields ?? {},
    },
    srtmLogSha256: evidence.srtmLogSha256,
    drtmLogSha256: drtmUsed ? evidence.drtmLogSha256 : null,
    pcrIndices: allPcrIndices,
    drtmPcrIndices: drtmUsed ? drtmPcrIndices : [],
    policySha256: crypto.createHash('sha256')
      .update(JSON.stringify(policy)).digest('hex'),
  };
}
