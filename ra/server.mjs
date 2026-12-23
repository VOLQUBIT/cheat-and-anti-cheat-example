// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  loadTrustStore,
  verifyEkEnrollment,
  verifyRevocation,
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

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(name + ' is required');
  return value;
}

function loadJson(path, fallback) {
  if (!fs.existsSync(path)) return fallback;
  return JSON.parse(fs.readFileSync(path, 'utf8'));
}

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

function sha256Hex(data) {
  return sha256(data).toString('hex');
}

function isHex(value, length) {
  return typeof value === 'string' && new RegExp('^[0-9a-f]{' + length + '}$').test(value);
}

function normalizePcrPolicy(policy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw new Error('PCR allowlist is missing or malformed');
  }
  const normalized = {};
  for (let pcr = 0; pcr < 24; pcr++) {
    const allowed = policy[String(pcr)];
    if (!Array.isArray(allowed) || allowed.length === 0 ||
        allowed.some((value) => !isHex(value, 64))) {
      throw new Error('PCR allowlist needs SHA-256 values for PCR ' + pcr);
    }
    normalized[String(pcr)] = [...new Set(allowed)];
  }
  return normalized;
}

const obsoleteEnvironment = [
  'RA_POLICY_MODE',
  'RA_ALLOW_UNVERIFIED_EK',
  'RA_TRUST_FIRST_PCR',
  'RA_REVOCATION_MODE',
  'RA_ALLOW_REENROLL',
  'RA_REQUIRE_EVENT_PCRS',
];
for (const name of obsoleteEnvironment) {
  if (process.env[name] !== undefined) {
    throw new Error(name + ' is no longer supported; the strict policy is always enforced');
  }
}

const port = Number(process.env.PORT ?? 18080);
const host = process.env.RA_HOST ?? '0.0.0.0';
const storePath = process.env.RA_STORE_PATH ?? 'ra_state.json';
const observationPath = process.env.RA_OBSERVATION_LOG_PATH ?? 'ra_observations.jsonl';
const pcrPolicyPath = process.env.RA_PCR_POLICY_PATH ?? 'pcr_policy.json';
const enrollToken = requiredEnv('RA_ENROLL_TOKEN');
const secureBootPolicyPath = requiredEnv('RA_SECURE_BOOT_POLICY_PATH');
const measurementPolicyPath = requiredEnv('RA_SECURITY_MEASUREMENT_POLICY_PATH');
const azureAttestationUrl = requiredEnv('RA_AZURE_ATTESTATION_URL').replace(/\/$/, '');
const azureTenantId = requiredEnv('RA_AZURE_TENANT_ID');
const azureClientId = requiredEnv('RA_AZURE_CLIENT_ID');
const azureClientSecret = requiredEnv('RA_AZURE_CLIENT_SECRET');
const azurePolicyPath = requiredEnv('RA_AZURE_ATTESTATION_POLICY_PATH');
const azureAttestationApiVersion =
  process.env.RA_AZURE_ATTESTATION_API_VERSION ?? '2025-06-01';

const trustStorePath = process.env.RA_TPM_TRUST_STORE_PATH ??
  fileURLToPath(new URL('./trust/tpm/trust-store.json', import.meta.url));
const tpmTrustStore = loadTrustStore(trustStorePath);

const store = loadJson(storePath, { devices: {} });
store.devices ??= {};
store.tpmClocks ??= {};
const pcrPolicy = normalizePcrPolicy(loadJson(pcrPolicyPath, null));
const secureBootPolicy = normalizeSecureBootPolicy(
  loadJson(secureBootPolicyPath, null));
if (!secureBootPolicy) {
  throw new Error('Secure Boot PCR policy is required');
}
const securityMeasurementPolicy = normalizeMeasurementPolicy(
  loadJson(measurementPolicyPath, null));
const azurePolicyText = fs.readFileSync(azurePolicyPath, 'utf8');
const azurePolicyHash = computeAzurePolicyHash(azurePolicyText);
const requiredPcrs = Array.from({ length: 24 }, (_, index) => index);
const requiredEventPcrs = [0, 1, 2, 3, 4, 5, 6, 7];
const requiredDrtmEventPcrs = [17];
const challengeTtlMs = 60_000;
const maxBodyBytes = 16 * 1024 * 1024;
const challenges = new Map();
const enrollmentChallenges = new Map();
let azureAccessTokenCache = null;

function send(res, status, body) {
  const data = Buffer.from(JSON.stringify(body));
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': data.length,
  });
  res.end(data);
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBodyBytes) throw new Error('request too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function appendObservation(record) {
  fs.appendFileSync(observationPath, JSON.stringify(record) + '\n', 'utf8');
}

async function getAzureAccessToken() {
  if (azureAccessTokenCache && azureAccessTokenCache.expiresAt > Date.now() + 60_000) {
    return azureAccessTokenCache.token;
  }
  const response = await fetch(
    'https://login.microsoftonline.com/' + encodeURIComponent(azureTenantId) +
    '/oauth2/v2.0/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: azureClientId,
        client_secret: azureClientSecret,
        scope: 'https://attest.azure.net/.default',
      }),
      signal: AbortSignal.timeout(15000),
    });
  const body = await response.json().catch(() => ({}));
  if (!response.ok || typeof body.access_token !== 'string') {
    throw new Error('Azure Entra client-credentials token request failed: ' +
      (body.error_description || body.error || ('HTTP ' + response.status)));
  }
  const expiresIn = Number(body.expires_in ?? 0);
  azureAccessTokenCache = {
    token: body.access_token,
    expiresAt: Date.now() + Math.max(60, expiresIn) * 1000,
  };
  return azureAccessTokenCache.token;
}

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

function der(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(...parts) {
  return der(0x30, Buffer.concat(parts));
}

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
  if (typeof base64 !== 'string') throw new Error('AK public area is missing');
  const raw = Buffer.from(base64, 'base64');
  if (raw.length < 4 || raw.readUInt16BE(0) + 2 !== raw.length) {
    throw new Error('invalid TPM2B_PUBLIC for AK');
  }
  const reader = new Reader(raw.subarray(2));
  if (reader.u16() !== 0x0001) throw new Error('AK is not an RSA key');
  if (reader.u16() !== 0x000b) throw new Error('AK name algorithm is not SHA-256');
  const attributes = reader.u32();
  const requiredAttributes = 0x00050072;
  if ((attributes & requiredAttributes) !== requiredAttributes) {
    throw new Error('AK is not a restricted, fixedTPM signing key');
  }
  reader.tpm2b();

  const symmetric = reader.u16();
  if (symmetric !== 0x0010) throw new Error('AK must not use a symmetric key');
  const scheme = reader.u16();
  if (scheme !== 0x0014 || reader.u16() !== 0x000b) {
    throw new Error('AK must use RSASSA-SHA256');
  }
  const keyBits = reader.u16();
  if (keyBits < 2048) throw new Error('AK RSA key is smaller than 2048 bits');
  const rawExponent = reader.u32();
  const modulus = reader.tpm2b();
  if (!reader.done() || modulus.length === 0) throw new Error('invalid RSA unique area');

  const exponent = rawExponent === 0 ? 65537n : BigInt(rawExponent);
  const rsaPublicKey = derSequence(derInteger(BigInt('0x' + modulus.toString('hex'))),
    derInteger(exponent));
  const rsaAlgorithm = derSequence(
    Buffer.from('06092a864886f70d010101', 'hex'),
    Buffer.from('0500', 'hex'),
  );
  const spki = derSequence(rsaAlgorithm, der(0x03,
    Buffer.concat([Buffer.from([0]), rsaPublicKey])));
  const publicKey = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  return {
    publicKey,
    fingerprint256: sha256Hex(spki),
    attributes,
    keyBits,
    exponent: exponent.toString(),
  };
}

function parseQuote(rawQuote) {
  const outer = new Reader(rawQuote);
  const attestation = outer.tpm2b();
  if (!outer.done()) throw new Error('trailing data after TPM2B_ATTEST');

  const reader = new Reader(attestation);
  if (reader.u32() !== 0xff544347) throw new Error('bad TPMS_ATTEST magic');
  if (reader.u16() !== 0x8018) throw new Error('attestation is not TPM2_ST_ATTEST_QUOTE');
  const qualifiedSigner = reader.tpm2b();
  const nameReader = new Reader(qualifiedSigner);
  if (nameReader.u16() !== 0x000b || qualifiedSigner.length !== 34) {
    throw new Error('invalid qualifiedSigner TPM2B_NAME');
  }
  const extraData = reader.tpm2b();
  const clock = {
    value: reader.u64(),
    resetCount: reader.u32(),
    restartCount: reader.u32(),
    safe: reader.u8() !== 0,
  };
  const firmwareVersion = reader.u64();

  if (reader.u32() !== 1) throw new Error('exactly one PCR selection is required');
  if (reader.u16() !== 0x000b) throw new Error('SHA-256 PCR bank is required');
  const selectionSize = reader.u8();
  if (selectionSize !== 3) throw new Error('PCR selection must cover 0 through 23');
  if (!reader.take(selectionSize).equals(Buffer.from([0xff, 0xff, 0xff]))) {
    throw new Error('quote must cover PCR 0 through 23');
  }
  const pcrDigest = reader.tpm2b();
  if (pcrDigest.length !== 32 || !reader.done()) throw new Error('invalid quoted PCR digest');

  return {
    attestation,
    qualifiedSigner,
    extraData,
    clock,
    firmwareVersion,
    selectedPcrs: requiredPcrs,
    pcrDigest,
  };
}

function verifyQuoteSignature(parsed, rawSignature, publicKey) {
  const reader = new Reader(rawSignature);
  const signatureAlgorithm = reader.u16();
  const hashAlgorithm = reader.u16();
  const signature = reader.tpm2b();
  if (!reader.done()) throw new Error('trailing data in TPMT_SIGNATURE');
  if (signatureAlgorithm !== 0x0014 || hashAlgorithm !== 0x000b) {
    throw new Error('only RSASSA-SHA256 TPM signatures are supported');
  }
  const valid = crypto.verify(
    'sha256',
    parsed.attestation,
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
    signature,
  );
  if (!valid) throw new Error('TPM quote signature mismatch');
}

function moduleInventoryHash(modules) {
  if (!Array.isArray(modules)) throw new Error('module list is missing');
  const hash = crypto.createHash('sha256');
  for (const module of modules) {
    if (!isHex(module?.imageBase, 16) ||
        !Number.isInteger(module?.imageSize) || module.imageSize < 0 ||
        typeof module?.path !== 'string') {
      throw new Error('malformed module entry');
    }
    const path = Buffer.from(module.path, 'utf8');
    if (path.length > 255) throw new Error('module path is too long');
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

function tpm2b(data) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(data.length);
  return Buffer.concat([length, data]);
}

function kdfaSha256(key, label, contextU = Buffer.alloc(0), contextV = Buffer.alloc(0),
                    bits) {
  const outputLength = Math.ceil(bits / 8);
  const chunks = [];
  let counter = 1;
  let total = 0;
  const bitsBuffer = Buffer.alloc(4);
  bitsBuffer.writeUInt32BE(bits);
  while (total < outputLength) {
    const counterBuffer = Buffer.alloc(4);
    counterBuffer.writeUInt32BE(counter++);
    const digest = crypto.createHmac('sha256', key)
      .update(counterBuffer)
      .update(Buffer.from(label, 'ascii'))
      .update(Buffer.from([0]))
      .update(contextU)
      .update(contextV)
      .update(bitsBuffer)
      .digest();
    chunks.push(digest);
    total += digest.length;
  }
  return Buffer.concat(chunks).subarray(0, outputLength);
}

function computeAkName(akPublicAreaBase64) {
  const raw = Buffer.from(akPublicAreaBase64, 'base64');
  if (raw.length < 4 || raw.readUInt16BE(0) + 2 !== raw.length) {
    throw new Error('invalid enrolled AK public area');
  }
  const algorithm = Buffer.alloc(2);
  algorithm.writeUInt16BE(0x000b);
  return Buffer.concat([algorithm, sha256(raw.subarray(2))]);
}

function computeAkQualifiedName(akPublicAreaBase64) {
  const akName = computeAkName(akPublicAreaBase64);
  const algorithm = Buffer.alloc(2);
  algorithm.writeUInt16BE(0x000b);
  return Buffer.concat([
    algorithm,
    sha256(Buffer.concat([Buffer.from('4000000b', 'hex'), akName])),
  ]);
}

function generateCredentialActivation(ekPublicKey, akName, secret) {
  if (ekPublicKey.asymmetricKeyType !== 'rsa') {
    throw new Error('TPM credential activation currently requires an RSA EK');
  }
  const seed = crypto.randomBytes(16);
  const encryptedSeed = crypto.publicEncrypt({
    key: ekPublicKey,
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: 'sha256',
    oaepLabel: Buffer.from('IDENTITY\0', 'ascii'),
  }, seed);
  const encryptedSecret = tpm2b(encryptedSeed);

  const symmetricKey = kdfaSha256(seed, 'STORAGE', akName, Buffer.alloc(0), 128);
  const credentialValue = tpm2b(secret);
  const cipher = crypto.createCipheriv('aes-128-cfb', symmetricKey, Buffer.alloc(16));
  const encryptedIdentity = Buffer.concat([cipher.update(credentialValue), cipher.final()]);

  const macKey = kdfaSha256(seed, 'INTEGRITY', Buffer.alloc(0), Buffer.alloc(0), 256);
  const integrityHmac = crypto.createHmac('sha256', macKey)
    .update(encryptedIdentity)
    .update(akName)
    .digest();
  const credentialBlob = tpm2b(Buffer.concat([tpm2b(integrityHmac), encryptedIdentity]));
  return { credentialBlob, encryptedSecret };
}

function decodeBase64(value, label) {
  if (typeof value !== 'string' || value.length === 0) throw new Error(label + ' is missing');
  return Buffer.from(value, 'base64');
}

async function verifyEnrollmentTpmIdentity(body) {
  const certificateValues = Array.isArray(body.ekCertificates) ? body.ekCertificates : [];
  const intermediateValues = Array.isArray(body.ekIntermediates) ? body.ekIntermediates : [];
  if (certificateValues.length > 16 || intermediateValues.length > 32) {
    throw new Error('too many EK certificates');
  }
  const leafDers = certificateValues.map((value, index) =>
    decodeBase64(value, 'EK certificate ' + index));
  const intermediateDers = intermediateValues.map((value, index) =>
    decodeBase64(value, 'EK intermediate ' + index));
  const ekPublicBlob = body.ekPublicBlob
    ? decodeBase64(body.ekPublicBlob, 'EK public blob') : Buffer.alloc(0);
  if (leafDers.some((der) => der.length > 16 * 1024) ||
      intermediateDers.some((der) => der.length > 16 * 1024) ||
      ekPublicBlob.length > 4 * 1024) {
    throw new Error('EK identity material is too large');
  }

  const base = {
    ekCertificates: certificateValues,
    ekIntermediates: intermediateValues,
    ekPublicBlob: body.ekPublicBlob ?? '',
  };
  if (leafDers.length === 0 || ekPublicBlob.length === 0) {
    throw new Error('TPM EK certificate and public key are required');
  }
  const verified = verifyEkEnrollment({
    leafDers,
    intermediateDers,
    ekPublicBlob,
    trustStore: tpmTrustStore,
  });
  const revocation = await verifyRevocation(verified.chain);
  return {
    verified: true,
    verifiedAt: new Date().toISOString(),
    ...base,
    ...verified,
    revocation,
  };
}

function verifyStoredTpmIdentity(enrollment) {
  const identity = enrollment?.ek;
  if (!identity?.verified) {
    throw new Error('device enrollment does not contain a verified Intel/AMD TPM EK chain' +
      (identity?.reason ? ': ' + identity.reason : ''));
  }
  const verified = verifyEkEnrollment({
    leafDers: identity.ekCertificates.map((value, index) =>
      decodeBase64(value, 'stored EK certificate ' + index)),
    intermediateDers: identity.ekIntermediates.map((value, index) =>
      decodeBase64(value, 'stored EK intermediate ' + index)),
    ekPublicBlob: decodeBase64(identity.ekPublicBlob, 'stored EK public blob'),
    trustStore: tpmTrustStore,
  });
  const revocation = verifyStoredRevocation(verified.chain, identity.revocation);
  if (verified.vendor !== identity.vendor ||
      verified.rootFingerprint256 !== identity.rootFingerprint256 ||
      verified.leafFingerprint256 !== identity.leafFingerprint256 ||
      verified.ekPublicKey.spkiSha256 !== identity.ekPublicKey?.spkiSha256) {
    throw new Error('stored TPM identity no longer matches its enrolled chain');
  }
  const result = {
    verified: true,
    ...verified,
    revocation,
  };
  Object.defineProperty(result, 'chain', { value: verified.chain, enumerable: false });
  return result;
}

function verifyPcrAllowlist(pcrValues) {
  for (const pcr of requiredPcrs) {
    const allowed = pcrPolicy[String(pcr)];
    if (!Array.isArray(allowed) || !allowed.includes(pcrValues[String(pcr)])) {
      throw new Error('PCR ' + pcr + ' is not in the allowlist');
    }
  }
  return { allowlistSha256: sha256Hex(JSON.stringify(pcrPolicy)) };
}

function verifyTpmClock(deviceId, clock) {
  const previous = store.tpmClocks[deviceId];
  if (!previous) return;
  if (clock.resetCount < previous.resetCount ||
      (clock.resetCount === previous.resetCount &&
        clock.restartCount < previous.restartCount) ||
      (clock.resetCount === previous.resetCount &&
        clock.restartCount === previous.restartCount &&
        clock.value < BigInt(previous.value))) {
    throw new Error('TPM clock rolled back for ' + deviceId);
  }
}

function rememberTpmClock(deviceId, clock) {
  store.tpmClocks[deviceId] = {
    value: clock.value.toString(),
    resetCount: clock.resetCount,
    restartCount: clock.restartCount,
  };
  fs.writeFileSync(storePath, JSON.stringify(store, null, 2) + '\n', 'utf8');
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'POST' && req.url === '/azure-attest') {
    try {
      const body = await readJson(req);
      const proxyNonce = String(body.proxyNonce ?? '').toLowerCase();
      if (!isHex(proxyNonce, 64)) throw new Error('malformed Azure proxy nonce');
      const challenge = challenges.get(proxyNonce) ?? enrollmentChallenges.get(proxyNonce);
      if (!challenge || Date.now() > challenge.expiresAt) {
        throw new Error('unknown or expired Azure Attestation challenge');
      }
      const data = String(body.data ?? '');
      if (!/^[A-Za-z0-9_-]+$/.test(data) || data.length > 2 * 1024 * 1024) {
        throw new Error('malformed Azure Attestation protocol data');
      }
      if (process.env.RA_AZURE_PROTOCOL_TRACE === '1') {
        console.log('Azure protocol request:',
          Buffer.from(data, 'base64url').toString('utf8'));
      }
      const accessToken = await getAzureAccessToken();
      const upstream = await fetch(
        azureAttestationUrl + '/attest/Tpm?api-version=' +
          encodeURIComponent(azureAttestationApiVersion), {
          method: 'POST',
          headers: {
            authorization: 'Bearer ' + accessToken,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ data }),
          signal: AbortSignal.timeout(30000),
        });
      const responseBody = await upstream.text();
      if (process.env.RA_AZURE_PROTOCOL_TRACE === '1' && !upstream.ok) {
        console.log('Azure protocol error:', upstream.status, responseBody);
      }
      res.writeHead(upstream.status, {
        'content-type': upstream.headers.get('content-type') || 'application/json',
        'content-length': Buffer.byteLength(responseBody),
      });
      res.end(responseBody);
    } catch (error) {
      send(res, 502, {
        error: {
          code: 'AzureAttestationProxyFailure',
          message: error.message,
        },
      });
    }
    return;
  }

  if (req.method === 'POST' && req.url === '/enroll/challenge') {
    try {
      const body = await readJson(req);
      if (String(body.token ?? '') !== enrollToken) throw new Error('invalid enrollment token');
      const deviceId = String(body.deviceId ?? '');
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(deviceId)) throw new Error('invalid deviceId');
      const nonce = crypto.randomBytes(32);
      const expiresAt = Date.now() + challengeTtlMs;
      enrollmentChallenges.set(nonce.toString('hex'), {
        deviceId,
        expiresAt,
      });
      return send(res, 200, {
        deviceId,
        nonce: nonce.toString('hex'),
        azureAttestation: {
          required: true,
          proxyPath: '/azure-attest',
        },
        expiresAt: new Date(expiresAt).toISOString(),
      });
    } catch (error) {
      return send(res, 403, { result: 'deny', reason: error.message });
    }
  }

  if (req.method === 'POST' && req.url === '/enroll') {
    const observation = { checkedAt: new Date().toISOString(), route: '/enroll' };
    try {
      const body = await readJson(req);
      if (String(body.token ?? '') !== enrollToken) throw new Error('invalid enrollment token');
      const deviceId = String(body.deviceId ?? '');
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(deviceId)) throw new Error('invalid deviceId');
      if (body.azureAttestationToken !== undefined) {
        const nonceHex = String(body.nonce ?? '').toLowerCase();
        if (!isHex(nonceHex, 64)) throw new Error('malformed enrollment nonce');
        const nonceChallenge = enrollmentChallenges.get(nonceHex);
        enrollmentChallenges.delete(nonceHex);
        if (!nonceChallenge || nonceChallenge.deviceId !== deviceId ||
            Date.now() > nonceChallenge.expiresAt) {
          throw new Error('unknown, reused, expired, or cross-device enrollment nonce');
        }
        const verified = await verifyAzureAttestationToken(
          String(body.azureAttestationToken ?? ''),
          {
            endpoint: azureAttestationUrl,
            expectedRelyingPartyDataHex: nonceHex,
            expectedPolicyHash: azurePolicyHash,
          });
        const previous = store.devices[deviceId];
        if (previous && (
            previous.credentialType !== 'azure-attestation' ||
            previous.azureAttestation?.tpmRequestKeySha256 !==
              verified.tpmRequestKeySha256)) {
          throw new Error('device enrollment identity cannot be replaced');
        }
        const enrolledAt = previous?.enrolledAt ?? new Date().toISOString();
        store.devices[deviceId] = {
          credentialType: 'azure-attestation',
          deviceId,
          azureAttestation: {
            endpoint: verified.endpoint,
            tpmRequestKeySha256: verified.tpmRequestKeySha256,
            tpmRequestKeyBinding: verified.tpmRequestKeyBinding,
            tpmRequestKeyNameAlg: verified.tpmRequestKeyNameAlg,
            tpmRequestKeyObjectAttributes:
              verified.tpmRequestKeyObjectAttributes,
            policyHash: verified.policyHash,
            signingKeyId: verified.signingKeyId,
            enrolledAt,
          },
          enrolledAt,
        };
        fs.writeFileSync(storePath, JSON.stringify(store, null, 2) + '\n', 'utf8');
        observation.deviceId = deviceId;
        observation.tpmIdentity = {
          verified: true,
          method: 'microsoft-azure-attestation',
          tpmRequestKeySha256: verified.tpmRequestKeySha256,
          tpmRequestKeyBinding: verified.tpmRequestKeyBinding,
          endpoint: verified.endpoint,
          policyHash: verified.policyHash,
        };
        appendObservation({ result: 'allow', ...observation });
        return send(res, 200, {
          result: 'enrolled',
          deviceId,
          tpmIdentity: observation.tpmIdentity,
        });
      }
      const akBase64 = String(body.akPublicArea ?? '');
      const ak = parseAkPublicArea(akBase64);
      const tpmIdentity = await verifyEnrollmentTpmIdentity(body);
      const previous = store.devices[deviceId];
      if (previous && (
          previous.akFingerprint256 !== ak.fingerprint256 ||
          previous.ek?.verified !== true ||
          previous.ek.leafFingerprint256 !== tpmIdentity.leafFingerprint256 ||
          previous.ek.rootFingerprint256 !== tpmIdentity.rootFingerprint256 ||
          previous.ek.ekPublicKey?.spkiSha256 !== tpmIdentity.ekPublicKey.spkiSha256)) {
        throw new Error('device enrollment identity cannot be replaced');
      }
      store.devices[deviceId] = {
        credentialType: 'ek-activation',
        akPublicArea: akBase64,
        akFingerprint256: ak.fingerprint256,
        akAttributes: ak.attributes,
        akKeyBits: ak.keyBits,
        ek: tpmIdentity,
        enrolledAt: previous?.enrolledAt ?? new Date().toISOString(),
      };
      fs.writeFileSync(storePath, JSON.stringify(store, null, 2) + '\n', 'utf8');
      observation.deviceId = deviceId;
      observation.akFingerprint256 = ak.fingerprint256;
      observation.tpmIdentity = {
        verified: tpmIdentity.verified,
        vendor: tpmIdentity.vendor,
        rootName: tpmIdentity.rootName,
        rootFingerprint256: tpmIdentity.rootFingerprint256,
        leafFingerprint256: tpmIdentity.leafFingerprint256,
        chainFingerprints256: tpmIdentity.chainFingerprints256,
        revocation: tpmIdentity.revocation,
        reason: tpmIdentity.reason,
      };
      appendObservation({ result: 'allow', ...observation });
      return send(res, 200, {
        result: 'enrolled',
        deviceId,
        akFingerprint256: ak.fingerprint256,
        tpmIdentity: observation.tpmIdentity,
      });
    } catch (error) {
      try { appendObservation({ result: 'deny', reason: error.message, observed: observation }); } catch {}
      return send(res, 403, { result: 'deny', reason: error.message });
    }
  }

  if (req.method === 'POST' && req.url === '/challenge') {
    try {
      const body = await readJson(req);
      const deviceId = String(body.deviceId ?? '');
      const enrollment = store.devices[deviceId];
      if (!enrollment) throw new Error('device is not enrolled');
      const now = Date.now();
      for (const [nonce, challenge] of challenges) {
        if (challenge.expiresAt < now) challenges.delete(nonce);
      }
      for (const [nonce, challenge] of enrollmentChallenges) {
        if (challenge.expiresAt < now) enrollmentChallenges.delete(nonce);
      }
      if (enrollment.credentialType === 'azure-attestation') {
        const nonce = crypto.randomBytes(32);
        const expiresAt = now + challengeTtlMs;
        challenges.set(nonce.toString('hex'), {
          deviceId,
          expiresAt,
          activation: null,
          azureAttestation: true,
        });
        return send(res, 200, {
          deviceId,
          nonce: nonce.toString('hex'),
          pcrs: requiredPcrs,
          hashAlgorithm: 'sha256',
          azureAttestation: {
            required: true,
            proxyPath: '/azure-attest',
          },
          expiresAt: new Date(expiresAt).toISOString(),
        });
      }
      const identity = verifyStoredTpmIdentity(enrollment);
      const leafCertificate = identity.chain?.[0]?.parsed?.cert;
      if (!leafCertificate) throw new Error('verified EK leaf certificate is unavailable');
      const secret = crypto.randomBytes(32);
      const generated = generateCredentialActivation(
        leafCertificate.publicKey,
        computeAkName(enrollment.akPublicArea),
        secret,
      );
      const activation = {
        algorithm: 'TPM2_ActivateCredential',
        credentialBlob: generated.credentialBlob.toString('base64'),
        encryptedSecret: generated.encryptedSecret.toString('base64'),
      };
      const activationState = {
        secret,
        credentialBlob: activation.credentialBlob,
        encryptedSecret: activation.encryptedSecret,
      };
      const nonce = crypto.randomBytes(32);
      const expiresAt = now + challengeTtlMs;
      challenges.set(nonce.toString('hex'), { deviceId, expiresAt, activation: activationState });
      return send(res, 200, {
        deviceId,
        nonce: nonce.toString('hex'),
        pcrs: requiredPcrs,
        hashAlgorithm: 'sha256',
        activation,
        azureAttestation: {
          required: true,
          proxyPath: '/azure-attest',
        },
        expiresAt: new Date(expiresAt).toISOString(),
      });
    } catch (error) {
      return send(res, 403, { result: 'deny', reason: error.message });
    }
  }

  if (req.method === 'POST' && req.url === '/activation/verify') {
    try {
      const body = await readJson(req);
      const deviceId = String(body.deviceId ?? '');
      const nonceHex = String(body.nonce ?? '').toLowerCase();
      const challenge = challenges.get(nonceHex);
      challenges.delete(nonceHex);
      if (!challenge || challenge.deviceId !== deviceId || Date.now() > challenge.expiresAt) {
        throw new Error('unknown, reused, expired, or cross-device nonce');
      }
      if (!challenge.activation) throw new Error('activation challenge is unavailable');
      const result = decodeBase64(body.result, 'activation result');
      if (result.length !== 32 ||
          !crypto.timingSafeEqual(result, challenge.activation.secret)) {
        throw new Error('AK is not bound to the enrolled EK');
      }
      return send(res, 200, {
        result: 'allow',
        deviceId,
        akEkBinding: {
          verified: true,
          method: 'TPM2_ActivateCredential',
        },
      });
    } catch (error) {
      return send(res, 403, { result: 'deny', reason: error.message });
    }
  }

  if (req.method === 'POST' && req.url === '/verify') {
    const checkedAt = new Date().toISOString();
    const observation = { checkedAt };
    try {
      const body = await readJson(req);
      const deviceId = String(body.deviceId ?? '');
      observation.deviceId = deviceId;
      const enrollment = store.devices[deviceId];
      if (!enrollment) throw new Error('device is not enrolled');

      const nonceHex = String(body.nonce ?? '').toLowerCase();
      if (!isHex(nonceHex, 64)) throw new Error('malformed nonce');
      const challenge = challenges.get(nonceHex);
      challenges.delete(nonceHex);
      if (!challenge || challenge.deviceId !== deviceId || Date.now() > challenge.expiresAt) {
        throw new Error('unknown, reused, expired, or cross-device nonce');
      }
      const nonce = Buffer.from(nonceHex, 'hex');

      const azureEnrollment = enrollment.credentialType === 'azure-attestation';
      let ak = null;
      let akQualifiedName = null;
      if (!azureEnrollment) {
        ak = parseAkPublicArea(enrollment.akPublicArea);
        akQualifiedName = computeAkQualifiedName(enrollment.akPublicArea);
        if (ak.fingerprint256 !== enrollment.akFingerprint256) {
          throw new Error('enrolled AK fingerprint mismatch');
        }
        const tpmIdentity = verifyStoredTpmIdentity(enrollment);
        observation.tpmIdentity = tpmIdentity;
        if (!challenge.activation) throw new Error('AK/EK activation challenge is unavailable');
        const activationResult = decodeBase64(body.activationResult, 'activation result');
        if (activationResult.length !== 32 ||
            !crypto.timingSafeEqual(activationResult, challenge.activation.secret)) {
          throw new Error('AK is not bound to the enrolled EK (ActivateCredential failed)');
        }
        observation.akEkBinding = {
          verified: true,
          method: 'TPM2_ActivateCredential',
        };
      } else if (!challenge.azureAttestation) {
        throw new Error('Azure Attestation challenge state is missing');
      }

      const reportBytes = Buffer.from(String(body.report ?? ''), 'base64');
      const reportHash = sha256Hex(reportBytes);
      if (reportHash !== String(body.reportSha256 ?? '').toLowerCase()) {
        throw new Error('report SHA-256 mismatch');
      }
      const report = JSON.parse(reportBytes.toString('utf8'));
      if (report.version !== 4 || report.deviceId !== deviceId || report.nonce !== nonceHex) {
        throw new Error('report identity or nonce mismatch');
      }

      const pcrValues = {};
      const pcrDigest = crypto.createHash('sha256');
      for (const pcr of requiredPcrs) {
        const value = body.pcrValues?.[String(pcr)];
        if (!isHex(String(value ?? '').toLowerCase(), 64)) {
          throw new Error('PCR ' + pcr + ' is missing or malformed');
        }
        const normalized = String(value).toLowerCase();
        pcrValues[String(pcr)] = normalized;
        pcrDigest.update(Buffer.from(normalized, 'hex'));
      }
      const digest = pcrDigest.digest();
      if (report.pcrDigestSha256 !== digest.toString('hex')) {
        throw new Error('report is not bound to the PCR digest');
      }

      let rawQuote = null;
      let rawSignature = null;
      let parsed = null;
      let azureAttestation = null;
      if (!azureEnrollment) {
        rawQuote = Buffer.from(String(body.quote ?? ''), 'base64');
        rawSignature = Buffer.from(String(body.signature ?? ''), 'base64');
        parsed = parseQuote(rawQuote);
        const expectedExtraData = Buffer.concat([nonce, Buffer.from(reportHash, 'hex')]);
        if (!crypto.timingSafeEqual(parsed.extraData, expectedExtraData)) {
          throw new Error('quote does not commit to nonce and report hash');
        }
        if (!parsed.clock.safe) throw new Error('TPM clock is not safe');
        verifyQuoteSignature(parsed, rawSignature, ak.publicKey);
        if (!crypto.timingSafeEqual(parsed.qualifiedSigner, akQualifiedName)) {
          throw new Error(
            'quote qualifiedSigner is not the enrolled AK qualified Name: expected=' +
            akQualifiedName.toString('hex') +
            ' actual=' + parsed.qualifiedSigner.toString('hex'));
        }
        verifyTpmClock(deviceId, parsed.clock);
        if (!crypto.timingSafeEqual(digest, parsed.pcrDigest)) {
          throw new Error('quoted PCR digest mismatch');
        }
      } else {
        const expectedRelyingPartyData = Buffer.concat([
          nonce,
          Buffer.from(reportHash, 'hex'),
        ]).toString('hex');
        azureAttestation = await verifyAzureAttestationToken(
          String(body.azureAttestationToken ?? ''),
          {
            endpoint: azureAttestationUrl,
            expectedRelyingPartyDataHex: expectedRelyingPartyData,
            expectedPolicyHash: azurePolicyHash,
            expectedTpmRequestKeySha256:
              enrollment.azureAttestation?.tpmRequestKeySha256,
          });
        observation.azureAttestation = azureAttestation;
        observation.tpmIdentity = {
          verified: true,
          method: 'microsoft-azure-attestation',
          endpoint: azureAttestation.endpoint,
          tpmRequestKeySha256: azureAttestation.tpmRequestKeySha256,
          tpmRequestKeyBinding: azureAttestation.tpmRequestKeyBinding,
          policyHash: azureAttestation.policyHash,
        };
      }

      const eventLog = Buffer.from(String(body.eventLog ?? ''), 'base64');
      if (report.tcgLogSha256 !== sha256Hex(eventLog) ||
          report.tcgLogBytes !== eventLog.length) {
        throw new Error('report is not bound to the TCG event log');
      }
      const eventSummary = replayEventLog(eventLog, pcrValues, requiredEventPcrs);

      let drtmSummary = null;
      if (!Number.isInteger(report.drtmTbsStatus) || report.drtmTbsStatus < 0) {
        throw new Error('malformed DRTM TBS status');
      }
      if (report.drtmLogAvailable === true) {
        if (!/^[0-9a-f]{64}$/.test(String(report.drtmLogSha256 ?? ''))) {
          throw new Error('DRTM event log hash is missing or malformed');
        }
        const drtmEventLog = Buffer.from(String(body.drtmEventLog ?? ''), 'base64');
        if (report.drtmLogSha256 !== sha256Hex(drtmEventLog) ||
            report.drtmLogBytes !== drtmEventLog.length) {
          throw new Error('report is not bound to the DRTM event log');
        }
        drtmSummary = replayEventLog(
          drtmEventLog, pcrValues, requiredDrtmEventPcrs);
      } else if (report.drtmLogAvailable === false) {
        if (report.drtmLogSha256 !== '' || report.drtmLogBytes !== 0 ||
            body.drtmEventLog !== undefined) {
          throw new Error('unavailable DRTM log contains unexpected evidence');
        }
      } else {
        throw new Error('malformed DRTM evidence flag');
      }

      const modules = Array.isArray(body.modules) ? body.modules : [];
      let moduleHash = null;
      let moduleInventoryMatches = null;
      if (report.posture && typeof report.posture === 'object') {
        moduleHash = moduleInventoryHash(modules);
        moduleInventoryMatches =
          report.posture.moduleCount === modules.length &&
          report.posture.moduleInventorySha256 === moduleHash;
      }
      const measurementEvidence = {
        srtmLogSha256: sha256Hex(eventLog),
        drtmLogSha256: drtmSummary ? report.drtmLogSha256 : null,
        drtmVerified: Boolean(drtmSummary),
        wbcl: mergeWbclEvidence(eventSummary.wbcl, drtmSummary?.wbcl),
      };
      const securityMeasurements = Object.fromEntries(
        requiredSecurityMeasurementFeatures.map((feature) => [
          feature,
          evaluateMeasurementPolicy(
            feature, measurementEvidence, pcrValues, securityMeasurementPolicy),
        ]));

      observation.nonce = nonceHex;
      if (!azureEnrollment) {
        observation.akFingerprint256 = ak.fingerprint256;
        observation.quote = {
          sha256: sha256Hex(rawQuote),
          firmwareVersion: parsed.firmwareVersion.toString(),
          qualifiedSignerSha256: sha256Hex(parsed.qualifiedSigner),
          pcrDigestSha256: digest.toString('hex'),
          selectedPcrs: parsed.selectedPcrs,
          clock: {
            value: parsed.clock.value.toString(),
            resetCount: parsed.clock.resetCount,
            restartCount: parsed.clock.restartCount,
            safe: parsed.clock.safe,
          },
        };
      }
      observation.pcrValues = pcrValues;
      observation.eventLog = eventSummary;
      observation.drtmEventLog = drtmSummary;
      observation.securityMeasurements = securityMeasurements;
      observation.agentModuleInventory = {
        independentlyVerified: false,
        present: Boolean(report.posture),
        reportedCount: report.posture?.moduleCount ?? null,
        reportedHash: report.posture?.moduleInventorySha256 ?? null,
        computedHash: moduleHash,
        matchesReport: moduleInventoryMatches,
      };
      observation.agentFileHashes = {
        independentlyVerified: false,
        driver: report.driver,
        agent: report.agent,
        reason: 'The client-computed hashes are not used for connection eligibility.',
      };
      observation.modules = modules;
      observation.report = report;
      observation.reportSha256 = reportHash;
      observation.raw = azureEnrollment ? {
        format: 2,
        credentialType: 'azure-attestation',
        endpoint: azureAttestation.endpoint,
        token: String(body.azureAttestationToken),
        report: String(body.report),
        eventLog: String(body.eventLog),
        drtmEventLog: body.drtmEventLog === undefined ? null : String(body.drtmEventLog),
        modules,
        pcrValues,
      } : {
        format: 1,
        akPublicArea: enrollment.akPublicArea,
        quote: rawQuote.toString('base64'),
        signature: rawSignature.toString('base64'),
        report: String(body.report),
        eventLog: String(body.eventLog),
        drtmEventLog: body.drtmEventLog === undefined ? null : String(body.drtmEventLog),
        modules,
        pcrValues,
        activation: {
          secret: challenge.activation.secret.toString('base64'),
          result: String(body.activationResult ?? ''),
          credentialBlob: challenge.activation.credentialBlob,
          encryptedSecret: challenge.activation.encryptedSecret,
        },
      };

      const pcrPolicyResult = verifyPcrAllowlist(pcrValues);
      const secureBoot = evaluateSecureBoot(
        pcrValues, secureBootPolicy, eventSummary);
      const posture = evaluatePostureReport(
        report, secureBoot, securityMeasurements);
      observation.posture = posture;
      observation.pcrPolicy = pcrPolicyResult;

      if (!azureEnrollment) rememberTpmClock(deviceId, parsed.clock);
      const result = {
        result: 'allow',
        deviceId,
        checkedAt,
        observed: observation,
      };
      appendObservation(result);
      const responseObservation = { ...observation };
      delete responseObservation.raw;
      return send(res, 200, { ...result, observed: responseObservation });
    } catch (error) {
      try {
        appendObservation({ result: 'deny', reason: error.message, observed: observation });
      } catch {}
      return send(res, 403, { result: 'deny', reason: error.message });
    }
  }

  if (req.method === 'GET' && req.url === '/health') {
    return send(res, 200, {
      result: 'ok',
      enrolledDevices: Object.keys(store.devices).length,
      pcrPolicyLoaded: pcrPolicy !== null,
      securityMeasurements: {
        required: requiredSecurityMeasurementFeatures,
        policyLoaded: true,
        serverPlatformIndependent: true,
      },
      azureAttestation: {
        required: true,
        endpoint: azureAttestationUrl,
        policyHash: azurePolicyHash,
      },
      tpmTrust: {
        source: tpmTrustStore.source,
        roots: tpmTrustStore.roots.length,
        intermediates: tpmTrustStore.intermediates.length,
        vendors: [...new Set(tpmTrustStore.roots.map((root) => root.vendor))],
        unverifiedEkAllowed: false,
        revocationRequired: true,
        secureBootPolicy: secureBootPolicy ? {
          pcr: secureBootPolicy.pcr,
          allowedValues: secureBootPolicy.allowedSha256.length,
        } : null,
      },
    });
  }

  send(res, 404, { error: 'not found' });
});

server.listen(port, host, () => {
  const address = server.address();
  const listeningPort = typeof address === 'object' && address ? address.port : port;
  console.log('RA server listening on http://' + host + ':' + listeningPort +
    ' (strict policy)');
});
