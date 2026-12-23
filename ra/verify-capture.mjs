// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  loadTrustStore,
  verifyEkEnrollment,
  verifyStoredRevocation,
} from './tpm-chain.mjs';
import {
  evaluatePostureReport,
  evaluateSecureBoot,
  normalizeSecureBootPolicy,
} from './posture-policy.mjs';
import {
  evaluateMeasurementPolicy,
  normalizeMeasurementPolicy,
  requiredSecurityMeasurementFeatures,
} from './measurement-policy.mjs';
import { mergeWbclEvidence, replayEventLog } from './tcg-log.mjs';
import {
  computeAzurePolicyHash,
  verifyAzureAttestationToken,
} from './azure-attestation.mjs';

const [
  statePath,
  pcrPolicyPath,
  observationsPath,
  secureBootPolicyPathArg,
  measurementPolicyPathArg,
  trustStorePathArg,
] = process.argv.slice(2);
if (!statePath || !pcrPolicyPath || !observationsPath ||
    !secureBootPolicyPathArg || !measurementPolicyPathArg) {
  console.error('usage: node verify-capture.mjs <state.json> <pcr_policy.json> ' +
    '<observations.jsonl> <secure-boot-policy.json> ' +
    '<security-measurement-policy.json> [trust-store.json]');
  process.exit(1);
}

const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
const sha256Hex = (data) => sha256(data).toString('hex');
const isHex = (value, length) =>
  typeof value === 'string' && new RegExp('^[0-9a-f]{' + length + '}$').test(value);

class Reader {
  constructor(buffer) {
    this.buffer = buffer;
    this.offset = 0;
  }
  take(size) {
    if (!Number.isSafeInteger(size) || size < 0 || this.offset + size > this.buffer.length) {
      throw new Error('truncated TPM structure');
    }
    const value = this.buffer.subarray(this.offset, this.offset + size);
    this.offset += size;
    return value;
  }
  u8() { return this.take(1)[0]; }
  u16() { return this.take(2).readUInt16BE(0); }
  u32() { return this.take(4).readUInt32BE(0); }
  u64() { return this.take(8).readBigUInt64BE(0); }
  tpm2b() { return this.take(this.u16()); }
  done() { return this.offset === this.buffer.length; }
}

function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const der = (tag, content) =>
  Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
const derSequence = (...parts) => der(0x30, Buffer.concat(parts));
function derInteger(unsigned) {
  let value = unsigned;
  const bytes = [];
  while (value > 0n) {
    bytes.unshift(Number(value & 0xffn));
    value >>= 8n;
  }
  if (bytes.length === 0) bytes.push(0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return der(0x02, Buffer.from(bytes));
}

function parseAkPublicArea(base64) {
  const raw = Buffer.from(base64, 'base64');
  if (raw.length < 4 || raw.readUInt16BE(0) + 2 !== raw.length) {
    throw new Error('invalid TPM2B_PUBLIC for AK');
  }
  const reader = new Reader(raw.subarray(2));
  if (reader.u16() !== 0x0001 || reader.u16() !== 0x000b) {
    throw new Error('AK is not an RSA-SHA256 key');
  }
  const attributes = reader.u32();
  if ((attributes & 0x00050072) !== 0x00050072) {
    throw new Error('AK is not a restricted fixedTPM signing key');
  }
  reader.tpm2b();
  if (reader.u16() !== 0x0010) throw new Error('AK has an unexpected symmetric algorithm');
  if (reader.u16() !== 0x0014 || reader.u16() !== 0x000b) {
    throw new Error('AK scheme is not RSASSA-SHA256');
  }
  const keyBits = reader.u16();
  const rawExponent = reader.u32();
  const modulus = reader.tpm2b();
  if (keyBits < 2048 || !reader.done() || modulus.length === 0) {
    throw new Error('invalid AK RSA public area');
  }
  const exponent = rawExponent === 0 ? 65537n : BigInt(rawExponent);
  const rsaPublicKey = derSequence(
    derInteger(BigInt('0x' + modulus.toString('hex'))),
    derInteger(exponent),
  );
  const algorithm = derSequence(
    Buffer.from('06092a864886f70d010101', 'hex'),
    Buffer.from('0500', 'hex'),
  );
  const spki = derSequence(algorithm, der(0x03,
    Buffer.concat([Buffer.from([0]), rsaPublicKey])));
  return {
    publicKey: crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' }),
    fingerprint256: sha256Hex(spki),
  };
}

function parseQuote(rawQuote) {
  const outer = new Reader(rawQuote);
  const attestation = outer.tpm2b();
  if (!outer.done()) throw new Error('trailing data after TPM2B_ATTEST');
  const reader = new Reader(attestation);
  if (reader.u32() !== 0xff544347 || reader.u16() !== 0x8018) {
    throw new Error('attestation is not a TPM quote');
  }
  const qualifiedSigner = reader.tpm2b();
  const signedName = new Reader(qualifiedSigner);
  if (signedName.u16() !== 0x000b || qualifiedSigner.length !== 34) {
    throw new Error('invalid qualifiedSigner');
  }
  const extraData = reader.tpm2b();
  const clock = {
    value: reader.u64(),
    resetCount: reader.u32(),
    restartCount: reader.u32(),
    safe: reader.u8() !== 0,
  };
  const firmwareVersion = reader.u64();
  if (reader.u32() !== 1 || reader.u16() !== 0x000b) {
    throw new Error('unexpected PCR selection');
  }
  const size = reader.u8();
  if (size !== 3 || !reader.take(size).equals(Buffer.from([0xff, 0xff, 0xff]))) {
    throw new Error('quote does not cover PCR 0 through 23');
  }
  const pcrDigest = reader.tpm2b();
  if (pcrDigest.length !== 32 || !reader.done()) throw new Error('invalid quoted PCR digest');
  return {
    attestation,
    qualifiedSigner,
    extraData,
    clock,
    firmwareVersion,
    pcrDigest,
  };
}

function verifyQuoteSignature(parsed, rawSignature, publicKey) {
  const reader = new Reader(rawSignature);
  const signatureAlgorithm = reader.u16();
  const hashAlgorithm = reader.u16();
  const signature = reader.tpm2b();
  if (!reader.done() || signatureAlgorithm !== 0x0014 || hashAlgorithm !== 0x000b) {
    throw new Error('unexpected TPM signature format');
  }
  if (!crypto.verify('sha256', parsed.attestation, {
    key: publicKey,
    padding: crypto.constants.RSA_PKCS1_PADDING,
  }, signature)) {
    throw new Error('TPM quote RSA signature verification failed');
  }
}

function moduleInventoryHash(modules) {
  const hash = crypto.createHash('sha256');
  for (const module of modules) {
    if (!isHex(module?.imageBase, 16) ||
        !Number.isInteger(module?.imageSize) || module.imageSize < 0 ||
        typeof module?.path !== 'string') {
      throw new Error('malformed captured module');
    }
    const path = Buffer.from(module.path, 'utf8');
    const pathLength = Buffer.alloc(2);
    pathLength.writeUInt16LE(path.length);
    const base = Buffer.alloc(8);
    base.writeBigUInt64LE(BigInt('0x' + module.imageBase));
    const size = Buffer.alloc(4);
    size.writeUInt32LE(module.imageSize);
    hash.update(pathLength).update(path).update(base).update(size);
  }
  return hash.digest('hex');
}

const store = JSON.parse(fs.readFileSync(statePath, 'utf8'));
const pcrPolicy = JSON.parse(fs.readFileSync(pcrPolicyPath, 'utf8'));
const observations = fs.readFileSync(observationsPath, 'utf8')
  .trim().split('\n').map((line) => JSON.parse(line));
const entry = [...observations].reverse().find((item) =>
  item.result === 'allow' && item.observed?.raw);
if (!entry) throw new Error('no captured allow observation with raw evidence');

const deviceId = entry.deviceId;
const enrollment = store.devices?.[deviceId];
const raw = entry.observed.raw;
if (!enrollment) throw new Error('device is not present in enrollment state');
const secureBootPolicy = normalizeSecureBootPolicy(
  JSON.parse(fs.readFileSync(secureBootPolicyPathArg, 'utf8')));
if (!secureBootPolicy) throw new Error('Secure Boot PCR policy is required');
const securityMeasurementPolicy = normalizeMeasurementPolicy(
  JSON.parse(fs.readFileSync(measurementPolicyPathArg, 'utf8')));
const azureEnrollment = enrollment.credentialType === 'azure-attestation' ||
  raw.credentialType === 'azure-attestation';
let verifiedEk = null;
let revocation = null;
let ak = null;
if (!azureEnrollment) {
  const trustStorePath = trustStorePathArg ??
    fileURLToPath(new URL('./trust/tpm/trust-store.json', import.meta.url));
  const trustStore = loadTrustStore(trustStorePath);
  const enrolledEk = enrollment.ek;
  if (!enrolledEk?.verified) throw new Error('enrollment has no verified Intel/AMD EK chain');
  verifiedEk = verifyEkEnrollment({
    leafDers: enrolledEk.ekCertificates.map((value, index) =>
      Buffer.from(value, 'base64')),
    intermediateDers: enrolledEk.ekIntermediates.map((value, index) =>
      Buffer.from(value, 'base64')),
    ekPublicBlob: Buffer.from(enrolledEk.ekPublicBlob, 'base64'),
    trustStore,
  });
  revocation = verifyStoredRevocation(verifiedEk.chain, enrolledEk.revocation);
  if (verifiedEk.vendor !== enrolledEk.vendor ||
      verifiedEk.rootFingerprint256 !== enrolledEk.rootFingerprint256 ||
      verifiedEk.leafFingerprint256 !== enrolledEk.leafFingerprint256 ||
      verifiedEk.ekPublicKey.spkiSha256 !== enrolledEk.ekPublicKey?.spkiSha256) {
    throw new Error('captured enrollment EK chain does not match the pinned state');
  }
  if (raw.akPublicArea !== enrollment.akPublicArea) {
    throw new Error('captured AK does not match the enrolled AK');
  }
  ak = parseAkPublicArea(raw.akPublicArea);
  if (ak.fingerprint256 !== enrollment.akFingerprint256) {
    throw new Error('AK fingerprint does not match enrollment');
  }
}

const report = JSON.parse(Buffer.from(raw.report, 'base64').toString('utf8'));
const reportHash = sha256Hex(Buffer.from(raw.report, 'base64'));
if (report.version !== 4 || report.deviceId !== deviceId) {
  throw new Error('report identity mismatch');
}
const nonce = Buffer.from(report.nonce, 'hex');
if (nonce.length !== 32) throw new Error('invalid report nonce');

let rawQuote = null;
let quote = null;
let azureAttestation = null;
if (!azureEnrollment) {
  rawQuote = Buffer.from(raw.quote, 'base64');
  const rawSignature = Buffer.from(raw.signature, 'base64');
  quote = parseQuote(rawQuote);
  const rawAkPublic = Buffer.from(raw.akPublicArea, 'base64');
  const akName = Buffer.concat([
    Buffer.from('000b', 'hex'),
    sha256(rawAkPublic.subarray(2)),
  ]);
  const akQualifiedName = Buffer.concat([
    Buffer.from('000b', 'hex'),
    sha256(Buffer.concat([Buffer.from('4000000b', 'hex'), akName])),
  ]);
  if (!crypto.timingSafeEqual(quote.qualifiedSigner, akQualifiedName)) {
    throw new Error('Quote qualifiedSigner does not match the enrolled AK qualified Name');
  }
  if (raw.activation) {
    const secret = Buffer.from(raw.activation.secret, 'base64');
    const result = Buffer.from(raw.activation.result, 'base64');
    if (secret.length !== 32 || result.length !== 32 ||
        !crypto.timingSafeEqual(secret, result)) {
      throw new Error('captured AK/EK activation result does not match the server challenge');
    }
  }
  if (!quote.clock.safe) throw new Error('TPM clock is not safe');
  if (!crypto.timingSafeEqual(
    quote.extraData, Buffer.concat([nonce, Buffer.from(reportHash, 'hex')]))) {
    throw new Error('Quote does not bind nonce and report hash');
  }
  verifyQuoteSignature(quote, rawSignature, ak.publicKey);
} else {
  const azurePolicyPath = process.env.RA_AZURE_ATTESTATION_POLICY_PATH;
  if (!azurePolicyPath) {
    throw new Error('RA_AZURE_ATTESTATION_POLICY_PATH is required for Azure captures');
  }
  const azurePolicyHash = computeAzurePolicyHash(
    fs.readFileSync(azurePolicyPath, 'utf8'));
  azureAttestation = await verifyAzureAttestationToken(String(raw.token ?? ''), {
    endpoint: raw.endpoint,
    expectedRelyingPartyDataHex: Buffer.concat([
      nonce,
      Buffer.from(reportHash, 'hex'),
    ]).toString('hex'),
    expectedPolicyHash: azurePolicyHash,
    expectedTpmRequestKeySha256:
      enrollment.azureAttestation?.tpmRequestKeySha256,
  });
}

const pcrDigest = crypto.createHash('sha256');
for (let pcr = 0; pcr < 24; pcr++) {
  const value = raw.pcrValues[String(pcr)];
  if (!isHex(value, 64)) throw new Error('missing captured PCR ' + pcr);
  if (!Array.isArray(pcrPolicy[String(pcr)]) || !pcrPolicy[String(pcr)].includes(value)) {
    throw new Error('captured PCR is outside the local allowlist: ' + pcr);
  }
  pcrDigest.update(Buffer.from(value, 'hex'));
}
const pcrDigestBytes = pcrDigest.digest();
if ((!azureEnrollment && !crypto.timingSafeEqual(pcrDigestBytes, quote.pcrDigest)) ||
    report.pcrDigestSha256 !== pcrDigestBytes.toString('hex')) {
  throw new Error('PCR digest does not match Quote and report');
}

const eventLog = Buffer.from(raw.eventLog, 'base64');
if (report.tcgLogSha256 !== sha256Hex(eventLog) || report.tcgLogBytes !== eventLog.length) {
  throw new Error('TCG log hash does not match report');
}
const eventSummary = replayEventLog(
  eventLog, raw.pcrValues, [0, 1, 2, 3, 4, 5, 6, 7]);
const secureBoot = evaluateSecureBoot(
  raw.pcrValues, secureBootPolicy, eventSummary);

let drtmSummary = null;
if (!Number.isInteger(report.drtmTbsStatus) || report.drtmTbsStatus < 0) {
  throw new Error('captured DRTM TBS status is malformed');
}
if (report.drtmLogAvailable === true) {
  if (!isHex(report.drtmLogSha256, 64)) {
    throw new Error('captured DRTM log hash is missing or malformed');
  }
  const drtmEventLog = Buffer.from(String(raw.drtmEventLog ?? ''), 'base64');
  if (report.drtmLogSha256 !== sha256Hex(drtmEventLog) ||
      report.drtmLogBytes !== drtmEventLog.length) {
    throw new Error('captured DRTM log does not match report');
  }
  drtmSummary = replayEventLog(drtmEventLog, raw.pcrValues, [17]);
} else if (report.drtmLogAvailable === false) {
  if (report.drtmLogSha256 !== '' || report.drtmLogBytes !== 0 ||
      raw.drtmEventLog !== null) {
    throw new Error('unavailable captured DRTM log contains unexpected evidence');
  }
} else {
  throw new Error('captured DRTM evidence flag is malformed');
}

const moduleHash = report.posture ? moduleInventoryHash(raw.modules) : null;
const moduleInventoryMatches = report.posture
  ? report.posture.moduleCount === raw.modules.length &&
    report.posture.moduleInventorySha256 === moduleHash
  : null;
const measurementEvidence = {
  srtmLogSha256: eventSummary.sha256,
  drtmLogSha256: drtmSummary ? report.drtmLogSha256 : null,
  drtmVerified: Boolean(drtmSummary),
  wbcl: mergeWbclEvidence(eventSummary.wbcl, drtmSummary?.wbcl),
};
const securityMeasurements = Object.fromEntries(
  requiredSecurityMeasurementFeatures.map((feature) => [
    feature,
    evaluateMeasurementPolicy(
      feature, measurementEvidence, raw.pcrValues, securityMeasurementPolicy),
  ]));
const posture = evaluatePostureReport(
  report, secureBoot, securityMeasurements);

console.log(JSON.stringify({
  verified: true,
  deviceId,
  credentialType: azureEnrollment ? 'azure-attestation' : 'ek-activation',
  akFingerprint256: ak?.fingerprint256 ?? null,
  quoteSha256: rawQuote ? sha256Hex(rawQuote) : null,
  reportSha256: reportHash,
  akEkBinding: entry.observed.akEkBinding ?? null,
  azureAttestation,
  secureBoot,
  tpmIdentity: verifiedEk ? {
    vendor: verifiedEk.vendor,
    rootName: verifiedEk.rootName,
    rootFingerprint256: verifiedEk.rootFingerprint256,
    leafFingerprint256: verifiedEk.leafFingerprint256,
    chainFingerprints256: verifiedEk.chainFingerprints256,
    ekPublicKey: verifiedEk.ekPublicKey,
    revocation,
  } : {
    verified: true,
    method: 'microsoft-azure-attestation',
    endpoint: azureAttestation.endpoint,
    tpmRequestKeySha256: azureAttestation.tpmRequestKeySha256,
    tpmRequestKeyBinding: azureAttestation.tpmRequestKeyBinding,
    policyHash: azureAttestation.policyHash,
  },
  nonce: report.nonce,
  pcrDigestSha256: pcrDigestBytes.toString('hex'),
  eventCount: eventSummary.eventCount,
  replayCheckedPcrs: eventSummary.replayCheckedPcrs,
  bootImages: eventSummary.bootImages,
  drtmEventLog: drtmSummary,
  securityMeasurements,
  moduleCount: raw.modules.length,
  moduleInventoryMatchesReport: moduleInventoryMatches,
  postureFlags: report.posture?.flags ?? null,
  posture,
}, null, 2));
