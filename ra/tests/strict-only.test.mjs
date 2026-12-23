// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  evaluatePostureReport,
  evaluateSecureBoot,
  normalizeSecureBootPolicy,
} from '../posture-policy.mjs';
import {
  verifyRevocation,
  verifyStoredRevocation,
} from '../tpm-chain.mjs';
import {
  evaluateMeasurementPolicy,
  normalizeMeasurementPolicy,
  requiredSecurityMeasurementFeatures,
} from '../measurement-policy.mjs';
import { mergeWbclEvidence, replayEventLog } from '../tcg-log.mjs';
import {
  computeAzurePolicyHash,
  computeTpmRequestKeySha256,
  verifyAzureAttestationToken,
} from '../azure-attestation.mjs';

const raDirectory = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const serverPath = path.join(raDirectory, 'server.mjs');
const zeroHash = '00'.repeat(32);
const goodHash = '11'.repeat(32);
const drtmLogHash = '22'.repeat(32);
const srtmLogHash = '33'.repeat(32);

function writeJson(filePath, value) {
  fs.writeFileSync(filePath, JSON.stringify(value, null, 2) + '\n', 'utf8');
}

function approvedMeasurementPolicy() {
  const drtmPcr = Object.fromEntries(
    [17, 18, 19, 20, 21, 22].map((pcr) => [String(pcr), [zeroHash]]));
  const allPcr = Object.fromEntries(
    Array.from({ length: 24 }, (_, pcr) => [String(pcr), [zeroHash]]));
  return Object.fromEntries(requiredSecurityMeasurementFeatures.map((feature) => [
    feature,
    {
      allowedSrtmLogSha256: [srtmLogHash],
      allowedPcr: allPcr,
      allowedDrtmLogSha256: [drtmLogHash],
      allowedDrtmPcr: drtmPcr,
    },
  ]));
}

function prepareConfig() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ra-strict-test-'));
  const pcrPolicyPath = path.join(directory, 'pcr_policy.json');
  const secureBootPolicyPath = path.join(directory, 'secure_boot_policy.json');
  const measurementPolicyPath = path.join(directory, 'security_measurement_policy.json');
  const azurePolicyPath = path.join(directory, 'azure_tpm_policy.txt');
  const statePath = path.join(directory, 'state.json');
  const observationsPath = path.join(directory, 'observations.jsonl');
  const pcrPolicy = Object.fromEntries(
    Array.from({ length: 24 }, (_, pcr) => [
      String(pcr),
      [pcr === 7 ? goodHash : zeroHash],
    ]),
  );
  writeJson(pcrPolicyPath, pcrPolicy);
  writeJson(secureBootPolicyPath, { pcr: 7, allowedSha256: [goodHash] });
  writeJson(measurementPolicyPath, approvedMeasurementPolicy());
  fs.writeFileSync(azurePolicyPath,
    'version=1.2;\nauthorizationrules { => permit(); };\nissuancerules {};\n');
  writeJson(statePath, {
    devices: {
      unverified: {
        akPublicArea: '',
        akFingerprint256: zeroHash,
        ek: { verified: false },
      },
    },
    tpmClocks: {},
  });
  return {
    directory,
    pcrPolicyPath,
    secureBootPolicyPath,
    measurementPolicyPath,
    azurePolicyPath,
    statePath,
    observationsPath,
  };
}

function serverEnvironment(config, extra = {}) {
  return {
    ...process.env,
    PORT: '0',
    RA_HOST: '127.0.0.1',
    RA_STORE_PATH: config.statePath,
    RA_OBSERVATION_LOG_PATH: config.observationsPath,
    RA_PCR_POLICY_PATH: config.pcrPolicyPath,
    RA_SECURE_BOOT_POLICY_PATH: config.secureBootPolicyPath,
    RA_SECURITY_MEASUREMENT_POLICY_PATH: config.measurementPolicyPath,
    RA_AZURE_ATTESTATION_URL: 'https://acdemo-test.attest.azure.net',
    RA_AZURE_TENANT_ID: '00000000-0000-0000-0000-000000000000',
    RA_AZURE_CLIENT_ID: '00000000-0000-0000-0000-000000000001',
    RA_AZURE_CLIENT_SECRET: 'test-only',
    RA_AZURE_ATTESTATION_POLICY_PATH: config.azurePolicyPath,
    RA_ENROLL_TOKEN: 'strict-test-token',
    ...extra,
  };
}

async function startStrictServer(t) {
  const config = prepareConfig();
  const child = spawn(process.execPath, [serverPath], {
    cwd: raDirectory,
    env: serverEnvironment(config),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(async () => {
    if (child.exitCode === null) {
      child.kill();
      await new Promise((resolve) => child.once('exit', resolve));
    }
    fs.rmSync(config.directory, { recursive: true, force: true });
  });

  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  child.stderr.on('data', (chunk) => { stderr += chunk; });

  const baseUrl = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      reject(new Error('server did not start: ' + stdout + stderr));
    }, 5000);
    child.stdout.on('data', () => {
      const match = /listening on http:\/\/127\.0\.0\.1:(\d+) \(strict policy\)/.exec(stdout);
      if (match) {
        clearTimeout(timeout);
        resolve('http://127.0.0.1:' + match[1]);
      }
    });
    child.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error('server exited with ' + code + ': ' + stderr));
    });
  });
  return { baseUrl, config };
}

function buildAkPublicArea() {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const modulus = Buffer.from(publicKey.export({ format: 'jwk' }).n, 'base64url');
  const body = Buffer.concat([
    Buffer.from('0001000b000500720000', 'hex'),
    Buffer.from('00100014000b080000000000', 'hex'),
    Buffer.from([(modulus.length >> 8) & 0xff, modulus.length & 0xff]),
    modulus,
  ]);
  const size = Buffer.alloc(2);
  size.writeUInt16BE(body.length);
  return Buffer.concat([size, body]).toString('base64');
}

function validReport(overrides = {}) {
  return {
    posture: {
      flags: 0x8c7,
      codeIntegrityOptions: 1,
      queryStatus: 0,
      moduleCount: 1,
      moduleInventorySha256: zeroHash,
      ...overrides,
    },
  };
}

function eventLogForPcr17(digest) {
  const spec = Buffer.alloc(33);
  spec.write('Spec ID Event03\0', 0, 'ascii');
  spec.writeUInt32LE(0, 16);
  spec[20] = 0;
  spec[21] = 2;
  spec[22] = 0;
  spec[23] = 1;
  spec.writeUInt32LE(1, 24);
  spec.writeUInt16LE(0x000b, 28);
  spec.writeUInt16LE(32, 30);
  spec[32] = 0;

  const first = Buffer.alloc(4 + 4 + 20 + 4 + spec.length);
  first.writeUInt32LE(0, 0);
  first.writeUInt32LE(0x00000003, 4);
  first.writeUInt32LE(spec.length, 28);
  spec.copy(first, 32);

  const measured = Buffer.alloc(4 + 4 + 4 + 2 + 32 + 4);
  measured.writeUInt32LE(17, 0);
  measured.writeUInt32LE(0x0000000c, 4);
  measured.writeUInt32LE(1, 8);
  measured.writeUInt16LE(0x000b, 12);
  digest.copy(measured, 14);
  measured.writeUInt32LE(0, 46);
  return Buffer.concat([first, measured]);
}

function u32Le(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32LE(value, 0);
  return buffer;
}

function u64Le(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64LE(BigInt(value), 0);
  return buffer;
}

function wbclTlv(type, value) {
  return Buffer.concat([u32Le(type), u32Le(value.length), value]);
}

function buildWbclTestLog({
  dmaDisabled = false,
  includeSecureBoot = true,
  nested = false,
  trustBoundaryPcr = 12,
} = {}) {
  const spec = Buffer.alloc(33);
  spec.write('Spec ID Event03\0', 0, 'ascii');
  spec.writeUInt32LE(0, 16);
  spec[20] = 0;
  spec[21] = 2;
  spec[22] = 0;
  spec[23] = 1;
  spec.writeUInt32LE(1, 24);
  spec.writeUInt16LE(0x000b, 28);
  spec.writeUInt16LE(32, 30);
  spec[32] = 0;
  const first = Buffer.alloc(4 + 4 + 20 + 4 + spec.length);
  first.writeUInt32LE(0, 0);
  first.writeUInt32LE(0x00000003, 4);
  first.writeUInt32LE(spec.length, 28);
  spec.copy(first, 32);

  const trustBody = Buffer.concat([
    wbclTlv(0x00040001, Buffer.from([0])),
    wbclTlv(0x00050001, Buffer.from([0])),
    wbclTlv(0x00050002, Buffer.from([1])),
    wbclTlv(0x00050003, Buffer.from([0])),
    wbclTlv(0x00050005, Buffer.from([0])),
    wbclTlv(0x00050006, Buffer.from([0])),
    wbclTlv(0x0005000a, u64Le(1)),
    wbclTlv(0x0005000c, u64Le(0)),
    wbclTlv(0x0005000d, Buffer.from([0])),
    wbclTlv(0x00050012, u64Le(1)),
    wbclTlv(0x00050021, Buffer.from([0])),
    wbclTlv(0x00050030, Buffer.from([1])),
    wbclTlv(0x000a0001, Buffer.from([1])),
    wbclTlv(0x000a0007, u64Le(1)),
    wbclTlv(0x000a0008, u32Le(1)),
    wbclTlv(0x000a000a, Buffer.from([0])),
  ]);
  const trustPayload = nested ? wbclTlv(0x40010001, trustBody) : trustBody;
  const trustBoundary = Buffer.concat([
    u32Le(0x40010001),
    u32Le(trustPayload.length),
    trustPayload,
  ]);
  const secureBootName = Buffer.from('SecureBoot', 'utf16le');
  const secureBoot = Buffer.concat([
    Buffer.from('61dfe48bca93d211aa0d00e098032b8c', 'hex'),
    u64Le(secureBootName.length / 2),
    u64Le(1),
    secureBootName,
    Buffer.from([1]),
  ]);
  const events = [
    { pcr: trustBoundaryPcr, type: 0x00000006, data: trustBoundary },
  ];
  if (includeSecureBoot) {
    events.push({ pcr: 7, type: 0x80000001, data: secureBoot });
  }
  if (dmaDisabled) {
    events.push({
      pcr: 7,
      type: 0x80000007,
      data: Buffer.from('DMA Protection Disabled', 'ascii'),
    });
  }

  const chunks = [first];
  const pcrValues = Array.from({ length: 24 }, () => Buffer.alloc(32));
  for (const event of events) {
    const digest = crypto.createHash('sha256').update(event.data).digest();
    const header = Buffer.alloc(4 + 4 + 4 + 2 + 32 + 4);
    header.writeUInt32LE(event.pcr, 0);
    header.writeUInt32LE(event.type, 4);
    header.writeUInt32LE(1, 8);
    header.writeUInt16LE(0x000b, 12);
    digest.copy(header, 14);
    header.writeUInt32LE(event.data.length, 46);
    chunks.push(header, event.data);
    pcrValues[event.pcr] = crypto.createHash('sha256')
      .update(Buffer.concat([pcrValues[event.pcr], digest]))
      .digest();
  }
  return {
    log: Buffer.concat(chunks),
    pcrValues: Object.fromEntries(
      pcrValues.map((value, pcr) => [String(pcr), value.toString('hex')])),
  };
}

function validWbclEvidence() {
  return {
    trustBoundaryEventCount: 1,
    values: {
      vbsVsmRequired: [true],
      vbsMandatoryEnforcement: [],
      vbsHvciPolicy: [1],
      codeIntegrity: [true],
      hypervisorBootDmaProtection: [true],
      hypervisorIommuPolicy: [0],
      vbsIommuRequired: [],
      osKernelDebug: [false],
      hypervisorDebug: [false],
      testSigning: [false],
      bootDebugging: [false],
      safeMode: [false],
      winPe: [false],
      flightSigning: [false],
    },
    dmaProtectionDisabledEvents: [],
  };
}

test('posture policy has no bypass and allows only when every strict condition is satisfied', () => {
  const secureBoot = { verified: true, reason: null };
  const proofs = Object.fromEntries(
    requiredSecurityMeasurementFeatures.map((feature) => [
      feature,
      {
        verified: true,
        source: 'tpm-srtm-drtm-wbcl',
      },
    ]));
  const result = evaluatePostureReport(validReport(), secureBoot, proofs);
  assert.equal(result.satisfied, true);
  assert.equal(result.decisionBasis, 'independent-tpm-measurements-only');
  assert.equal(result.agentReported.verificationSources.vbs, 'tpm-srtm-drtm-wbcl');
  assert.equal(result.agentReported.verificationSources.hvci, 'tpm-srtm-drtm-wbcl');
  assert.equal(result.agentReported.verificationSources.dse, 'tpm-srtm-drtm-wbcl');
  assert.equal(
    result.agentReported.verificationSources.dmaProtection,
    'tpm-srtm-drtm-wbcl',
  );
  assert.equal('connectionAllowed' in result, false);
  assert.equal('mode' in result, false);
  assert.equal('strictSatisfied' in result, false);

  assert.throws(
    () => evaluatePostureReport(validReport(), secureBoot),
    /VBS is not independently attested/,
  );
  assert.throws(
    () => evaluatePostureReport(
      validReport(), secureBoot, { vbs: proofs.vbs }),
    /HVCI is not independently attested/,
  );
  assert.throws(
    () => evaluatePostureReport(
      validReport(), secureBoot, { vbs: proofs.vbs, hvci: proofs.hvci }),
    /DSE is not independently attested/,
  );
  assert.throws(
    () => evaluatePostureReport(validReport(), secureBoot, {
      vbs: proofs.vbs,
      hvci: proofs.hvci,
      dse: proofs.dse,
    }),
    /DMA Protection is not independently attested/,
  );
  assert.throws(
    () => evaluatePostureReport(validReport(), { verified: false, reason: 'missing policy' }),
    /Secure Boot is not TPM-attested/,
  );
  const selfReportOnlyFailure = evaluatePostureReport(
    validReport({ flags: 0x0e }), secureBoot, proofs);
  assert.equal(selfReportOnlyFailure.satisfied, true);
  assert.equal(selfReportOnlyFailure.agentReported.satisfied, false);
});

test('DRTM Event03 replay binds PCR 17 to the TPM-quoted digest', () => {
  const digest = Buffer.alloc(32, 0x44);
  const log = eventLogForPcr17(digest);
  const pcr17 = crypto.createHash('sha256')
    .update(Buffer.alloc(32))
    .update(digest)
    .digest('hex');
  const summary = replayEventLog(log, { 17: pcr17 }, [17]);
  assert.equal(summary.eventCount, 2);
  assert.deepEqual(summary.replayCheckedPcrs, [17]);
  assert.throws(
    () => replayEventLog(log, { 17: '00'.repeat(32) }, [17]),
    /does not reproduce PCR 17/,
  );
});

test('WBCL replay extracts measured SecureBoot, TrustBoundary, and DMA-disable evidence', () => {
  const { log, pcrValues } = buildWbclTestLog({
    nested: true,
    trustBoundaryPcr: 14,
  });
  const summary = replayEventLog(log, pcrValues, [7, 14]);
  assert.deepEqual(summary.secureBoot, {
    observed: [true],
    enabled: true,
  });
  assert.equal(summary.wbcl.trustBoundaryEventCount, 1);
  assert.deepEqual(summary.wbcl.values.bootDebugging, [false]);
  assert.deepEqual(summary.wbcl.values.osKernelDebug, [false]);
  assert.deepEqual(summary.wbcl.values.codeIntegrity, [true]);
  assert.deepEqual(summary.wbcl.values.testSigning, [false]);
  assert.deepEqual(summary.wbcl.values.safeMode, [false]);
  assert.deepEqual(summary.wbcl.values.winPe, [false]);
  assert.deepEqual(summary.wbcl.values.hypervisorLaunchType, [1]);
  assert.deepEqual(summary.wbcl.values.hypervisorIommuPolicy, [0]);
  assert.deepEqual(summary.wbcl.values.hypervisorDebug, [false]);
  assert.deepEqual(summary.wbcl.values.vsmLaunchType, [1]);
  assert.deepEqual(summary.wbcl.values.flightSigning, [false]);
  assert.deepEqual(summary.wbcl.values.hypervisorBootDmaProtection, [true]);
  assert.deepEqual(summary.wbcl.values.vbsVsmRequired, [true]);
  assert.deepEqual(summary.wbcl.values.vbsHvciPolicy, [1]);
  assert.deepEqual(summary.wbcl.values.vbsMicrosoftBootChainRequired, [true]);
  assert.deepEqual(summary.wbcl.values.vbsVsmNoSecretsEnforced, [false]);
  assert.deepEqual(summary.wbcl.dmaProtectionDisabledEvents, []);

  const disabled = buildWbclTestLog({ dmaDisabled: true });
  const disabledSummary = replayEventLog(
    disabled.log, disabled.pcrValues, [7, 12]);
  assert.equal(disabledSummary.wbcl.dmaProtectionDisabledEvents.length, 1);
  assert.equal(
    disabledSummary.wbcl.dmaProtectionDisabledEvents[0].text,
    'DMA Protection Disabled',
  );
});

test('WBCL evidence is rejected when event data does not match its measured digest', () => {
  const { log, pcrValues } = buildWbclTestLog({ nested: true });
  const codeIntegrityTypeOffset = log.indexOf(u32Le(0x00050002));
  assert.notEqual(codeIntegrityTypeOffset, -1);
  log[codeIntegrityTypeOffset + 8] = 0;
  assert.throws(
    () => replayEventLog(log, pcrValues, [7, 12]),
    /WBCL TrustBoundary event digest does not match measured event data/,
  );

  const secureBoot = buildWbclTestLog();
  const secureBootNameOffset = secureBoot.log.indexOf(
    Buffer.from('SecureBoot', 'utf16le'));
  assert.notEqual(secureBootNameOffset, -1);
  secureBoot.log[secureBootNameOffset + 20] = 0;
  assert.throws(
    () => replayEventLog(secureBoot.log, secureBoot.pcrValues, [7, 12]),
    /SecureBoot UEFI variable event digest does not match measured event data/,
  );

  const dmaDisabled = buildWbclTestLog({ dmaDisabled: true });
  const dmaTextOffset = dmaDisabled.log.indexOf(
    Buffer.from('DMA Protection Disabled', 'ascii'));
  assert.notEqual(dmaTextOffset, -1);
  dmaDisabled.log[dmaTextOffset - 36] ^= 0xff;
  assert.throws(
    () => replayEventLog(
      dmaDisabled.log, dmaDisabled.pcrValues, [7, 12]),
    /DMA Protection Disabled event digest does not match measured event data/,
  );
});

test('SRTM and DRTM WBCL measurements are combined before policy evaluation', () => {
  const srtm = buildWbclTestLog({ trustBoundaryPcr: 12 });
  const drtm = buildWbclTestLog({
    includeSecureBoot: false,
    trustBoundaryPcr: 19,
  });
  const srtmSummary = replayEventLog(srtm.log, srtm.pcrValues, [7, 12]);
  const drtmSummary = replayEventLog(drtm.log, drtm.pcrValues, [19]);
  const wbcl = mergeWbclEvidence(srtmSummary.wbcl, drtmSummary.wbcl);
  assert.equal(wbcl.trustBoundaryEventCount, 2);
  assert.deepEqual(wbcl.values.codeIntegrity, [true, true]);
  assert.deepEqual(wbcl.values.hypervisorBootDmaProtection, [true, true]);

  const policy = normalizeMeasurementPolicy(approvedMeasurementPolicy());
  const pcrValues = Object.fromEntries(
    Array.from({ length: 24 }, (_, pcr) => [String(pcr), zeroHash]));
  const evidence = {
    srtmLogSha256: srtmLogHash,
    drtmLogSha256: drtmLogHash,
    drtmVerified: true,
    wbcl,
  };
  for (const feature of requiredSecurityMeasurementFeatures) {
    assert.equal(
      evaluateMeasurementPolicy(feature, evidence, pcrValues, policy).verified,
      true,
    );
  }
});

test('Secure Boot requires the measured UEFI SecureBoot variable and PCR 7 allowlist', () => {
  const policy = normalizeSecureBootPolicy({
    pcr: 7,
    allowedSha256: [goodHash],
  });
  const verified = evaluateSecureBoot(
    { 7: goodHash },
    policy,
    { secureBoot: { observed: [true], enabled: true } },
  );
  assert.equal(verified.verified, true);
  assert.equal(
    verified.provenance,
    'tpm-quote-pcr+uefi-secureboot-variable',
  );
  assert.deepEqual(verified.secureBootVariable, {
    observed: [true],
    enabled: true,
  });

  assert.equal(
    evaluateSecureBoot({ 7: goodHash }, policy, {}).verified,
    false,
  );
  assert.equal(
    evaluateSecureBoot(
      { 7: goodHash },
      policy,
      { secureBoot: { observed: [true, false], enabled: false } },
    ).verified,
    false,
  );
  assert.equal(
    evaluateSecureBoot(
      { 7: goodHash },
      policy,
      { secureBoot: { observed: [false], enabled: false } },
    ).verified,
    false,
  );
  assert.equal(
    evaluateSecureBoot(
      { 7: zeroHash },
      policy,
      { secureBoot: { observed: [true], enabled: true } },
    ).verified,
    false,
  );
});

test('security measurement policy independently verifies every boot security property', () => {
  const policy = normalizeMeasurementPolicy(approvedMeasurementPolicy());
  const pcrValues = Object.fromEntries(
    Array.from({ length: 24 }, (_, pcr) => [String(pcr), zeroHash]));
  const evidence = {
    srtmLogSha256: srtmLogHash,
    drtmLogSha256: drtmLogHash,
    drtmVerified: true,
    wbcl: validWbclEvidence(),
  };
  const evaluated = Object.fromEntries(
    requiredSecurityMeasurementFeatures.map((feature) => [
      feature,
      evaluateMeasurementPolicy(feature, evidence, pcrValues, policy),
    ]));
  for (const feature of requiredSecurityMeasurementFeatures) {
    assert.equal(evaluated[feature].verified, true);
  }
  assert.equal(evaluated.vbs.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.hvci.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.dse.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.dmaProtection.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.testSigningDisabled.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.codeIntegrityDebugDisabled.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.kernelDebuggerDisabled.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.bootDebuggingDisabled.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.notSafeMode.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.notWinPE.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.flightSigningNotEnabled.source, 'tpm-srtm-drtm-wbcl');
  assert.equal(evaluated.dmaProtection.wbcl.source, 'tcg-wbcl');
  assert.deepEqual(
    evaluated.dmaProtection.wbcl.fields.hypervisorBootDmaProtection,
    [true],
  );
  assert.equal(
    evaluateMeasurementPolicy(
      'hvci', { ...evidence, drtmLogSha256: goodHash }, pcrValues, policy).verified,
    false,
  );
  assert.equal(
    evaluateMeasurementPolicy(
      'dse', { ...evidence, srtmLogSha256: goodHash }, pcrValues, policy).verified,
    false,
  );
  assert.equal(
    evaluateMeasurementPolicy(
      'dmaProtection', evidence, { ...pcrValues, 19: goodHash }, policy).verified,
    false,
  );
  const srtmFallback = evaluateMeasurementPolicy(
    'vbs', { ...evidence, drtmVerified: false }, pcrValues, policy);
  assert.equal(srtmFallback.verified, true);
  assert.equal(srtmFallback.source, 'tpm-srtm-wbcl');
  assert.equal(srtmFallback.drtmLogSha256, null);
});

test('WBCL measurement policy rejects missing and unsafe measured values', () => {
  const policy = normalizeMeasurementPolicy(approvedMeasurementPolicy());
  const pcrValues = Object.fromEntries(
    Array.from({ length: 24 }, (_, pcr) => [String(pcr), zeroHash]));
  const evidence = {
    srtmLogSha256: srtmLogHash,
    drtmLogSha256: drtmLogHash,
    drtmVerified: true,
    wbcl: validWbclEvidence(),
  };
  const evaluate = (feature, wbcl) => evaluateMeasurementPolicy(
    feature, { ...evidence, wbcl }, pcrValues, policy);

  assert.equal(evaluate('vbs', undefined).verified, false);
  assert.equal(evaluate('dmaProtection', undefined).verified, false);

  const cases = [
    ['vbs', 'vbsVsmRequired', [false]],
    ['vbs', 'vbsMandatoryEnforcement', [false]],
    ['hvci', 'vbsHvciPolicy', [0]],
    ['hvci', 'vbsVsmRequired', [false]],
    ['dse', 'codeIntegrity', [false]],
    ['dmaProtection', 'hypervisorBootDmaProtection', [false]],
    ['testSigningDisabled', 'testSigning', [true]],
    ['codeIntegrityDebugDisabled', 'osKernelDebug', [true]],
    ['codeIntegrityDebugDisabled', 'hypervisorDebug', [true]],
    ['kernelDebuggerDisabled', 'osKernelDebug', [true]],
    ['bootDebuggingDisabled', 'bootDebugging', [true]],
    ['notSafeMode', 'safeMode', [true]],
    ['notWinPE', 'winPe', [true]],
    ['flightSigningNotEnabled', 'flightSigning', [true]],
  ];
  for (const [feature, field, value] of cases) {
    const wbcl = structuredClone(validWbclEvidence());
    wbcl.values[field] = value;
    assert.equal(
      evaluate(feature, wbcl).verified,
      false,
      feature + ' accepted ' + field + '=' + JSON.stringify(value),
    );
  }

  const missing = structuredClone(validWbclEvidence());
  delete missing.values.codeIntegrity;
  assert.equal(evaluate('dse', missing).verified, false);

  const dmaDisabled = structuredClone(validWbclEvidence());
  dmaDisabled.dmaProtectionDisabledEvents = [{
    pcr: 7,
    text: 'DMA Protection Disabled',
    digestSha256: zeroHash,
  }];
  assert.equal(evaluate('dmaProtection', dmaDisabled).verified, false);
});

test('hypervisor-ready boot passes every proof except VBS when VBS is not enforced', () => {
  const policy = normalizeMeasurementPolicy(approvedMeasurementPolicy());
  const pcrValues = Object.fromEntries(
    Array.from({ length: 24 }, (_, pcr) => [String(pcr), zeroHash]));
  const evaluateAll = (wbcl) => {
    const evidence = {
      srtmLogSha256: srtmLogHash,
      drtmLogSha256: drtmLogHash,
      drtmVerified: true,
      wbcl,
    };
    return Object.fromEntries(
      requiredSecurityMeasurementFeatures.map((feature) => [
        feature,
        evaluateMeasurementPolicy(feature, evidence, pcrValues, policy),
      ]));
  };

  const vbsNotMandatory = structuredClone(validWbclEvidence());
  vbsNotMandatory.values.vbsMandatoryEnforcement = [false];
  const vbsOnlyFailure = evaluateAll(vbsNotMandatory);
  assert.equal(vbsOnlyFailure.vbs.verified, false);
  for (const feature of requiredSecurityMeasurementFeatures) {
    if (feature !== 'vbs') {
      assert.equal(
        vbsOnlyFailure[feature].verified,
        true,
        feature + ' should still pass when only VBS enforcement is off',
      );
    }
  }
  assert.throws(
    () => evaluatePostureReport(
      validReport(),
      { verified: true, reason: null },
      vbsOnlyFailure,
    ),
    /VBS is not independently attested/,
  );

  const vbsDisabled = structuredClone(validWbclEvidence());
  vbsDisabled.values.vbsVsmRequired = [false];
  vbsDisabled.values.vbsHvciPolicy = [0];
  const vbsAndHvciFailure = evaluateAll(vbsDisabled);
  assert.equal(vbsAndHvciFailure.vbs.verified, false);
  assert.equal(vbsAndHvciFailure.hvci.verified, false);
  for (const feature of requiredSecurityMeasurementFeatures) {
    if (feature !== 'vbs' && feature !== 'hvci') {
      assert.equal(
        vbsAndHvciFailure[feature].verified,
        true,
        feature + ' should still pass when VBS and HVCI are disabled',
      );
    }
  }
});

test('baseline generator creates PCR, Secure Boot, and all-feature policies', (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ra-baseline-test-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const baselinePath = path.join(directory, 'baseline.json');
  const outputDirectory = path.join(directory, 'policies');
  writeJson(baselinePath, {
    capturedAt: new Date().toISOString(),
    pcrValues: Object.fromEntries(
      Array.from({ length: 24 }, (_, pcr) => [String(pcr), zeroHash])),
    srtmLogSha256: srtmLogHash,
    drtmAvailable: false,
    drtmLogSha256: '',
    drtmTbsStatus: 0x80284011,
  });
  const generated = spawnSync(process.execPath, [
    path.join(raDirectory, 'generate-baseline-policies.mjs'),
    baselinePath,
    outputDirectory,
  ], { encoding: 'utf8' });
  assert.equal(generated.status, 0, generated.stderr);
  const security = JSON.parse(fs.readFileSync(
    path.join(outputDirectory, 'security_measurement_policy.json'), 'utf8'));
  assert.deepEqual(Object.keys(security), requiredSecurityMeasurementFeatures);
  assert.deepEqual(security.hvci.allowedSrtmLogSha256, [srtmLogHash]);
  assert.equal('allowedDrtmLogSha256' in security.hvci, false);
});

test('Azure Attestation JWT verification pins issuer, signature, nonce, policy, and claims', async (t) => {
  const endpoint = 'https://attestation-unit-test.attest.azure.net';
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const kid = 'unit-test-key';
  const publicJwk = {
    ...publicKey.export({ format: 'jwk' }),
    alg: 'RS256',
    use: 'sig',
    kid,
  };
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  globalThis.fetch = async (url) => {
    if (String(url) === endpoint + '/.well-known/openid-configuration') {
      return new Response(JSON.stringify({
        issuer: endpoint,
        jwks_uri: endpoint + '/certs',
        id_token_signing_alg_values_supported: ['RS256'],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (String(url) === endpoint + '/certs') {
      return new Response(JSON.stringify({ keys: [publicJwk] }),
        { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response('{}', { status: 404 });
  };

  const nonce = Buffer.alloc(32, 0x31);
  const reportHash = Buffer.alloc(32, 0x32);
  const rpData = Buffer.concat([nonce, reportHash]);
  const policyHash = computeAzurePolicyHash('version=1.2;\n');
  const tpmRequestKey = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
    .publicKey.export({ format: 'jwk' });
  const tpmRequestKeySha256 = computeTpmRequestKeySha256(tpmRequestKey);
  const claims = {
    iss: endpoint,
    nbf: Math.floor(Date.now() / 1000) - 10,
    exp: Math.floor(Date.now() / 1000) + 600,
    cnf: { jwk: tpmRequestKey },
    nonce: rpData.toString('base64url'),
    rp_data: rpData.toString('base64url'),
    'x-ms-policy-hash': policyHash,
    'x-ms-tpm-request-key': {
      jwk: tpmRequestKey,
      info: {
        tpm_certify: {
          name_alg: 11,
          obj_attr: 0x40472,
          auth_policy: Buffer.alloc(32, 0x41).toString('base64url'),
        },
      },
    },
  };
  const signToken = (payloadClaims) => {
    const header = Buffer.from(JSON.stringify({
      alg: 'RS256',
      kid,
      typ: 'JWT',
    })).toString('base64url');
    const payload = Buffer.from(JSON.stringify(payloadClaims)).toString('base64url');
    const signingInput = header + '.' + payload;
    const signature = crypto.sign('sha256', Buffer.from(signingInput), {
      key: privateKey,
      padding: crypto.constants.RSA_PKCS1_PADDING,
    }).toString('base64url');
    return signingInput + '.' + signature;
  };
  const token = signToken(claims);
  const verified = await verifyAzureAttestationToken(token, {
    endpoint,
    expectedRelyingPartyDataHex: rpData.toString('hex'),
    expectedPolicyHash: policyHash,
    expectedTpmRequestKeySha256: tpmRequestKeySha256,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.source, 'microsoft-azure-attestation');
  assert.equal(verified.tpmRequestKeySha256, tpmRequestKeySha256);
  assert.equal(verified.tpmRequestKeyBinding, 'tpm_certify');
  assert.equal(verified.tpmRequestKeyNameAlg, 11);
  assert.equal(verified.tpmRequestKeyObjectAttributes, 0x40472);
  assert.deepEqual(verified.claims.relyingPartyDataClaims, ['rp_data', 'nonce']);
  await assert.rejects(
    verifyAzureAttestationToken(token, {
      endpoint,
      expectedRelyingPartyDataHex: Buffer.alloc(64, 0x44).toString('hex'),
      expectedPolicyHash: policyHash,
    }),
    /rp_data does not match/,
  );
  await assert.rejects(
    verifyAzureAttestationToken(token, {
      endpoint,
      expectedRelyingPartyDataHex: rpData.toString('hex'),
      expectedPolicyHash: policyHash,
      expectedTpmRequestKeySha256: '00'.repeat(32),
    }),
    /TPM request-key identity mismatch/,
  );
  const missingCertification = structuredClone(claims);
  delete missingCertification['x-ms-tpm-request-key'].info.tpm_certify;
  await assert.rejects(
    verifyAzureAttestationToken(signToken(missingCertification), {
      endpoint,
      expectedRelyingPartyDataHex: rpData.toString('hex'),
      expectedPolicyHash: policyHash,
    }),
    /not certified by a TPM AIK/,
  );
  const mismatchedConfirmation = structuredClone(claims);
  mismatchedConfirmation.cnf.jwk = crypto
    .generateKeyPairSync('rsa', { modulusLength: 2048 })
    .publicKey.export({ format: 'jwk' });
  await assert.rejects(
    verifyAzureAttestationToken(signToken(mismatchedConfirmation), {
      endpoint,
      expectedRelyingPartyDataHex: rpData.toString('hex'),
      expectedPolicyHash: policyHash,
    }),
    /confirmation key does not match the TPM request key/,
  );
  const tokenParts = token.split('.');
  tokenParts[2] = (tokenParts[2][0] === 'A' ? 'B' : 'A') + tokenParts[2].slice(1);
  await assert.rejects(
    verifyAzureAttestationToken(tokenParts.join('.'), {
      endpoint,
      expectedRelyingPartyDataHex: rpData.toString('hex'),
      expectedPolicyHash: policyHash,
      expectedTpmRequestKeySha256: tpmRequestKeySha256,
    }),
    /signature is invalid/,
  );
});

test('revocation checks cannot be disabled through legacy mode arguments', async () => {
  const chain = [
    {
      parsed: {
        subject: 'leaf',
        serialNumber: '01',
        crlDistributionPoints: [],
        ocspUrls: [],
      },
    },
    {
      parsed: {
        subject: 'root',
        serialNumber: '02',
        crlDistributionPoints: [],
        ocspUrls: [],
      },
    },
  ];
  assert.throws(
    () => verifyStoredRevocation(chain, { mode: 'off' }, { mode: 'off' }),
    /revocation check failed/,
  );
  await assert.rejects(
    verifyRevocation(chain, { mode: 'off' }),
    /revocation check failed/,
  );
});

test('strict server rejects unverified EK enrollment and legacy insecure settings', async (t) => {
  const { baseUrl, config } = await startStrictServer(t);

  const health = await fetch(baseUrl + '/health').then((response) => response.json());
  assert.equal('policyMode' in health, false);
  assert.equal(health.tpmTrust.unverifiedEkAllowed, false);
  assert.equal(health.tpmTrust.revocationRequired, true);
  assert.equal('connectionPolicy' in health.tpmTrust, false);
  assert.equal(health.pcrPolicyLoaded, true);
  assert.equal(health.securityMeasurements.policyLoaded, true);
  assert.equal(health.securityMeasurements.serverPlatformIndependent, true);
  assert.deepEqual(
    health.securityMeasurements.required,
    [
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
    ],
  );
  assert.equal(health.azureAttestation.required, true);
  assert.equal(health.azureAttestation.endpoint, 'https://acdemo-test.attest.azure.net');
  assert.equal(typeof health.azureAttestation.policyHash, 'string');

  const enrollment = await fetch(baseUrl + '/enroll', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      deviceId: 'vtpm',
      token: 'strict-test-token',
      akPublicArea: buildAkPublicArea(),
      ekPublicBlob: '',
      ekCertificates: [],
      ekIntermediates: [],
    }),
  });
  assert.equal(enrollment.status, 403);
  assert.match((await enrollment.json()).reason, /EK certificate and public key are required/);

  const challenge = await fetch(baseUrl + '/challenge', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ deviceId: 'unverified' }),
  });
  assert.equal(challenge.status, 403);
  assert.match((await challenge.json()).reason, /verified Intel\/AMD TPM EK chain/);

  for (const [name, value] of [
    ['RA_POLICY_MODE', 'lab'],
    ['RA_ALLOW_UNVERIFIED_EK', '1'],
    ['RA_TRUST_FIRST_PCR', '1'],
    ['RA_REVOCATION_MODE', 'off'],
    ['RA_ALLOW_REENROLL', '1'],
    ['RA_REQUIRE_EVENT_PCRS', '0'],
  ]) {
    const rejected = spawnSync(process.execPath, [serverPath], {
      cwd: raDirectory,
      env: serverEnvironment(config, { [name]: value }),
      encoding: 'utf8',
    });
    assert.notEqual(rejected.status, 0);
    assert.match(rejected.stderr, new RegExp(name + ' is no longer supported'));
  }

  const missingSecureBootPolicy = serverEnvironment(config);
  delete missingSecureBootPolicy.RA_SECURE_BOOT_POLICY_PATH;
  const noSecureBootPolicy = spawnSync(process.execPath, [serverPath], {
    cwd: raDirectory,
    env: missingSecureBootPolicy,
    encoding: 'utf8',
  });
  assert.notEqual(noSecureBootPolicy.status, 0);
  assert.match(noSecureBootPolicy.stderr, /RA_SECURE_BOOT_POLICY_PATH is required/);

  const missingMeasurementPolicy = serverEnvironment(config);
  delete missingMeasurementPolicy.RA_SECURITY_MEASUREMENT_POLICY_PATH;
  const noMeasurementPolicy = spawnSync(process.execPath, [serverPath], {
    cwd: raDirectory,
    env: missingMeasurementPolicy,
    encoding: 'utf8',
  });
  assert.notEqual(noMeasurementPolicy.status, 0);
  assert.match(
    noMeasurementPolicy.stderr,
    /RA_SECURITY_MEASUREMENT_POLICY_PATH is required/,
  );

  const missingPcrPolicy = spawnSync(process.execPath, [serverPath], {
    cwd: raDirectory,
    env: serverEnvironment(config, {
      RA_PCR_POLICY_PATH: path.join(config.directory, 'missing-pcr-policy.json'),
    }),
    encoding: 'utf8',
  });
  assert.notEqual(missingPcrPolicy.status, 0);
  assert.match(missingPcrPolicy.stderr, /PCR allowlist is missing or malformed/);
});
