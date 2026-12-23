// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import { createHash, timingSafeEqual } from 'node:crypto';
import {
  evaluatePostureReport,
  evaluateSecureBoot,
  normalizeSecureBootPolicy,
} from '../../posture-policy.mjs';
import {
  evaluateMeasurementPolicy,
  normalizeMeasurementPolicy,
  requiredSecurityMeasurementFeatures,
} from '../../measurement-policy.mjs';
import { mergeWbclEvidence, replayEventLog } from '../../tcg-log.mjs';
import { verifyAzureAttestationToken } from './azure-attestation.mjs';
import pcrPolicyJson from '../policies/pcr_policy.json';
import secureBootPolicyJson from '../policies/secure_boot_policy.json';
import measurementPolicyJson from '../policies/security_measurement_policy.json';

const requiredPcrs = Array.from({ length: 24 }, (_, index) => index);
const requiredEventPcrs = [0, 1, 2, 3, 4, 5, 6, 7];
const requiredDrtmEventPcrs = [17];
const challengeTtlMs = 60_000;
const maxBodyBytes = 16 * 1024 * 1024;
let azureAccessTokenCache = null;

function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

function isHex(value, length) {
  return typeof value === 'string' &&
    new RegExp('^[0-9a-f]{' + length + '}$').test(value);
}

function validateDeviceId(value) {
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(value)) {
    throw new Error('invalid deviceId');
  }
  return value;
}

function constantTimeStringEqual(left, right) {
  const leftHash = createHash('sha256').update(String(left)).digest();
  const rightHash = createHash('sha256').update(String(right)).digest();
  return timingSafeEqual(leftHash, rightHash);
}

function randomHex32() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Buffer.from(bytes).toString('hex');
}

function normalizePcrPolicy(policy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw new Error('PCR allowlist is missing or malformed');
  }
  const normalized = {};
  for (const pcr of requiredPcrs) {
    const allowed = policy[String(pcr)];
    if (!Array.isArray(allowed) || allowed.length === 0 ||
        allowed.some((value) => !isHex(value, 64))) {
      throw new Error('PCR allowlist needs SHA-256 values for PCR ' + pcr);
    }
    normalized[String(pcr)] = [...new Set(allowed)];
  }
  return normalized;
}

const pcrPolicy = normalizePcrPolicy(pcrPolicyJson);
const secureBootPolicy = normalizeSecureBootPolicy(secureBootPolicyJson);
const securityMeasurementPolicy = normalizeMeasurementPolicy(
  measurementPolicyJson);

function sendJson(status, value) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

function sendRaw(status, text, contentType = 'application/json; charset=utf-8') {
  return new Response(text, {
    status,
    headers: { 'content-type': contentType },
  });
}

async function readJson(request) {
  const text = await request.text();
  if (Buffer.byteLength(text) > maxBodyBytes) {
    throw new Error('request too large');
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('malformed JSON request');
  }
}

function requireString(value, label) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(label + ' is missing');
  }
  return value;
}

function decodeBase64(value, label) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(label + ' is missing');
  }
  return Buffer.from(value, 'base64');
}

async function getDevice(env, deviceId) {
  return env.RA_DB.prepare(
    'SELECT device_id, credential_type, azure_json, enrolled_at ' +
    'FROM devices WHERE device_id = ?'
  ).bind(deviceId).first();
}

async function putDevice(env, deviceId, enrollment) {
  await env.RA_DB.prepare(
    'INSERT INTO devices (device_id, credential_type, azure_json, enrolled_at) ' +
    'VALUES (?, ?, ?, ?) ' +
    'ON CONFLICT(device_id) DO UPDATE SET ' +
    'credential_type = excluded.credential_type, ' +
    'azure_json = excluded.azure_json, enrolled_at = excluded.enrolled_at'
  ).bind(
    deviceId,
    'azure-attestation',
    JSON.stringify(enrollment),
    new Date().toISOString(),
  ).run();
}

async function putChallenge(env, nonce, deviceId, kind, expiresAt) {
  await env.RA_DB.prepare(
    'INSERT INTO challenges (nonce, device_id, kind, expires_at) ' +
    'VALUES (?, ?, ?, ?)'
  ).bind(nonce, deviceId, kind, expiresAt).run();
}

async function getChallenge(env, nonce) {
  return env.RA_DB.prepare(
    'SELECT nonce, device_id, kind, expires_at FROM challenges WHERE nonce = ?'
  ).bind(nonce).first();
}

async function consumeChallenge(env, nonce, deviceId, kind) {
  const result = await env.RA_DB.prepare(
    'DELETE FROM challenges WHERE nonce = ? AND device_id = ? ' +
    'AND kind = ? AND expires_at > ? RETURNING nonce'
  ).bind(nonce, deviceId, kind, Date.now()).all();
  return result.results?.length ? result.results[0] : null;
}

async function cleanupChallenges(env) {
  await env.RA_DB.prepare(
    'DELETE FROM challenges WHERE expires_at <= ?'
  ).bind(Date.now()).run();
}

async function recordObservation(env, checkedAt, deviceId, result, value) {
  await env.RA_DB.prepare(
    'INSERT INTO observations (checked_at, device_id, result, json) ' +
    'VALUES (?, ?, ?, ?)'
  ).bind(
    checkedAt,
    deviceId || null,
    result,
    JSON.stringify(value),
  ).run();
}

async function getAzureAccessToken(env) {
  if (azureAccessTokenCache &&
      azureAccessTokenCache.expiresAt > Date.now() + 60_000) {
    return azureAccessTokenCache.token;
  }
  const response = await fetch(
    'https://login.microsoftonline.com/' +
    encodeURIComponent(env.AZURE_TENANT_ID) +
    '/oauth2/v2.0/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: env.AZURE_CLIENT_ID,
        client_secret: env.AZURE_CLIENT_SECRET,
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

function verifyPcrAllowlist(pcrValues) {
  for (const pcr of requiredPcrs) {
    const allowed = pcrPolicy[String(pcr)];
    if (!Array.isArray(allowed) || !allowed.includes(pcrValues[String(pcr)])) {
      throw new Error('PCR ' + pcr + ' is not in the allowlist');
    }
  }
  return { allowlistSha256: sha256Hex(JSON.stringify(pcrPolicy)) };
}

function verifyEnrollToken(env, token) {
  if (typeof env.RA_ENROLL_TOKEN !== 'string' ||
      env.RA_ENROLL_TOKEN.length < 32 ||
      !constantTimeStringEqual(token, env.RA_ENROLL_TOKEN)) {
    throw new Error('invalid enrollment token');
  }
}

async function handleEnrollChallenge(request, env) {
  const body = await readJson(request);
  const deviceId = validateDeviceId(String(body.deviceId ?? ''));
  verifyEnrollToken(env, body.token);
  await cleanupChallenges(env);
  const nonce = randomHex32();
  const expiresAt = Date.now() + challengeTtlMs;
  await putChallenge(env, nonce, deviceId, 'enroll', expiresAt);
  return sendJson(200, {
    deviceId,
    nonce,
    proxyPath: '/azure-attest',
    expiresAt: new Date(expiresAt).toISOString(),
  });
}

async function handleEnroll(request, env) {
  const body = await readJson(request);
  const deviceId = validateDeviceId(String(body.deviceId ?? ''));
  verifyEnrollToken(env, body.token);
  const nonce = String(body.nonce ?? '').toLowerCase();
  if (!isHex(nonce, 64)) throw new Error('malformed enrollment nonce');
  const challenge = await consumeChallenge(env, nonce, deviceId, 'enroll');
  if (!challenge) {
    throw new Error('unknown, reused, expired, or cross-device enrollment nonce');
  }
  const azure = await verifyAzureAttestationToken(
    String(body.azureAttestationToken ?? ''),
    {
      endpoint: env.AZURE_ATTESTATION_URL,
      expectedRelyingPartyDataHex: nonce,
      expectedPolicyHash: env.AZURE_POLICY_HASH,
    },
  );
  const previous = await getDevice(env, deviceId);
  if (previous) {
    const previousAzure = JSON.parse(previous.azure_json);
    if (previousAzure.tpmRequestKeySha256 !== azure.tpmRequestKeySha256) {
      throw new Error('device TPM identity replacement is not allowed');
    }
  }
  await putDevice(env, deviceId, {
    tpmRequestKeySha256: azure.tpmRequestKeySha256,
    endpoint: azure.endpoint,
    policyHash: azure.policyHash,
    enrolledAt: new Date().toISOString(),
  });
  return sendJson(200, {
    result: 'enrolled',
    deviceId,
    tpmIdentity: {
      verified: true,
      method: 'microsoft-azure-attestation',
      endpoint: azure.endpoint,
      tpmRequestKeySha256: azure.tpmRequestKeySha256,
      tpmRequestKeyBinding: azure.tpmRequestKeyBinding,
      policyHash: azure.policyHash,
    },
  });
}

async function handleChallenge(request, env) {
  const body = await readJson(request);
  const deviceId = validateDeviceId(String(body.deviceId ?? ''));
  const device = await getDevice(env, deviceId);
  if (!device) throw new Error('device is not enrolled');
  await cleanupChallenges(env);
  const nonce = randomHex32();
  const expiresAt = Date.now() + challengeTtlMs;
  await putChallenge(env, nonce, deviceId, 'verify', expiresAt);
  return sendJson(200, {
    deviceId,
    nonce,
    pcrs: requiredPcrs,
    hashAlgorithm: 'sha256',
    azureAttestation: {
      required: true,
      proxyPath: '/azure-attest',
    },
    expiresAt: new Date(expiresAt).toISOString(),
  });
}

async function handleAzureAttest(request, env) {
  const body = await readJson(request);
  const proxyNonce = String(body.proxyNonce ?? '').toLowerCase();
  if (!isHex(proxyNonce, 64)) {
    throw new Error('malformed Azure proxy nonce');
  }
  const challenge = await getChallenge(env, proxyNonce);
  if (!challenge || Date.now() > challenge.expires_at) {
    throw new Error('unknown or expired Azure Attestation challenge');
  }
  const data = String(body.data ?? '');
  if (!/^[A-Za-z0-9_-]+$/.test(data) || data.length > 2 * 1024 * 1024) {
    throw new Error('malformed Azure Attestation protocol data');
  }
  const accessToken = await getAzureAccessToken(env);
  const apiVersion = env.AZURE_ATTESTATION_API_VERSION || '2025-06-01';
  const upstream = await fetch(
    env.AZURE_ATTESTATION_URL + '/attest/Tpm?api-version=' +
    encodeURIComponent(apiVersion), {
      method: 'POST',
      headers: {
        authorization: 'Bearer ' + accessToken,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ data }),
      signal: AbortSignal.timeout(30000),
    });
  const responseBody = await upstream.text();
  return sendRaw(
    upstream.status,
    responseBody,
    upstream.headers.get('content-type') || 'application/json',
  );
}

async function handleVerify(request, env) {
  const checkedAt = new Date().toISOString();
  let deviceId = null;
  try {
    const body = await readJson(request);
    deviceId = String(body.deviceId ?? '');
    const device = await getDevice(env, deviceId);
    if (!device || device.credential_type !== 'azure-attestation') {
      throw new Error('device is not enrolled with Azure Attestation');
    }
    const nonceHex = String(body.nonce ?? '').toLowerCase();
    if (!isHex(nonceHex, 64)) throw new Error('malformed nonce');
    const challenge = await consumeChallenge(
      env, nonceHex, deviceId, 'verify');
    if (!challenge) {
      throw new Error('unknown, reused, expired, or cross-device nonce');
    }
    const nonce = Buffer.from(nonceHex, 'hex');
    const enrollment = JSON.parse(device.azure_json);

    const reportBytes = decodeBase64(body.report, 'report');
    const reportHash = sha256Hex(reportBytes);
    if (reportHash !== String(body.reportSha256 ?? '').toLowerCase()) {
      throw new Error('report SHA-256 mismatch');
    }
    const report = JSON.parse(reportBytes.toString('utf8'));
    if (report.version !== 4 || report.deviceId !== deviceId ||
        report.nonce !== nonceHex) {
      throw new Error('report identity or nonce mismatch');
    }

    const pcrValues = {};
    const pcrDigest = createHash('sha256');
    for (const pcr of requiredPcrs) {
      const value = String(body.pcrValues?.[String(pcr)] ?? '').toLowerCase();
      if (!isHex(value, 64)) {
        throw new Error('PCR ' + pcr + ' is missing or malformed');
      }
      pcrValues[String(pcr)] = value;
      pcrDigest.update(Buffer.from(value, 'hex'));
    }
    const digest = pcrDigest.digest();
    if (report.pcrDigestSha256 !== digest.toString('hex')) {
      throw new Error('report is not bound to the PCR digest');
    }

    const expectedRelyingPartyData = Buffer.concat([
      nonce,
      Buffer.from(reportHash, 'hex'),
    ]).toString('hex');
    const azureAttestation = await verifyAzureAttestationToken(
      String(body.azureAttestationToken ?? ''),
      {
        endpoint: env.AZURE_ATTESTATION_URL,
        expectedRelyingPartyDataHex: expectedRelyingPartyData,
        expectedPolicyHash: env.AZURE_POLICY_HASH,
        expectedTpmRequestKeySha256: enrollment.tpmRequestKeySha256,
      },
    );

    const eventLog = decodeBase64(body.eventLog, 'eventLog');
    if (report.tcgLogSha256 !== sha256Hex(eventLog) ||
        report.tcgLogBytes !== eventLog.length) {
      throw new Error('report is not bound to the TCG event log');
    }
    const eventSummary = replayEventLog(
      eventLog, pcrValues, requiredEventPcrs);

    let drtmSummary = null;
    if (report.drtmLogAvailable === true) {
      if (!isHex(String(report.drtmLogSha256 ?? ''), 64)) {
        throw new Error('DRTM event log hash is missing or malformed');
      }
      const drtmEventLog = decodeBase64(
        body.drtmEventLog, 'drtmEventLog');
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
          feature, measurementEvidence, pcrValues,
          securityMeasurementPolicy),
      ]));
    const pcrPolicyResult = verifyPcrAllowlist(pcrValues);
    const secureBoot = evaluateSecureBoot(
      pcrValues, secureBootPolicy, eventSummary);
    const posture = evaluatePostureReport(
      report, secureBoot, securityMeasurements);

    if (!secureBoot.verified) {
      throw new Error('Secure Boot is not independently attested');
    }
    for (const feature of requiredSecurityMeasurementFeatures) {
      if (!securityMeasurements[feature].verified) {
        throw new Error(feature + ' is not independently attested');
      }
    }
    if (!posture.satisfied) {
      throw new Error('posture is not satisfied');
    }

    const observation = {
      checkedAt,
      deviceId,
      azureAttestation,
      tpmIdentity: {
        verified: true,
        method: 'microsoft-azure-attestation',
        endpoint: azureAttestation.endpoint,
        tpmRequestKeySha256: azureAttestation.tpmRequestKeySha256,
        tpmRequestKeyBinding: azureAttestation.tpmRequestKeyBinding,
        policyHash: azureAttestation.policyHash,
      },
      reportSha256: reportHash,
      report,
      pcrValues,
      eventLog: eventSummary,
      drtmEventLog: drtmSummary,
      securityMeasurements,
      agentModuleInventory: {
        independentlyVerified: false,
        present: Boolean(report.posture),
        reportedCount: report.posture?.moduleCount ?? null,
      },
      agentFileHashes: {
        independentlyVerified: false,
        driver: report.driver,
        agent: report.agent,
        reason: 'Client-computed hashes are not used for connection eligibility.',
      },
      posture,
      pcrPolicy: pcrPolicyResult,
    };
    await recordObservation(env, checkedAt, deviceId, 'allow', observation);
    return sendJson(200, {
      result: 'allow',
      deviceId,
      checkedAt,
      observed: observation,
    });
  } catch (error) {
    try {
      await recordObservation(env, checkedAt, deviceId, 'deny', {
        checkedAt,
        deviceId,
        reason: error.message,
      });
    } catch {}
    return sendJson(403, { result: 'deny', reason: error.message });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (request.method === 'GET' && url.pathname === '/health') {
        const count = await env.RA_DB.prepare(
          'SELECT COUNT(*) AS count FROM devices'
        ).first();
        return sendJson(200, {
          result: 'ok',
          enrolledDevices: Number(count?.count ?? 0),
          pcrPolicyLoaded: true,
          securityMeasurements: {
            required: requiredSecurityMeasurementFeatures,
            policyLoaded: true,
            serverPlatformIndependent: true,
          },
          azureAttestation: {
            required: true,
            endpoint: env.AZURE_ATTESTATION_URL,
            policyHash: env.AZURE_POLICY_HASH,
          },
          tpmTrust: {
            source: 'Microsoft Azure Attestation TPM request-key certification',
            unverifiedEkAllowed: false,
            revocationRequired: true,
          },
          secureBootPolicy,
        });
      }
      if (request.method === 'POST' && url.pathname === '/azure-attest') {
        return await handleAzureAttest(request, env);
      }
      if (request.method === 'POST' && url.pathname === '/enroll/challenge') {
        return await handleEnrollChallenge(request, env);
      }
      if (request.method === 'POST' && url.pathname === '/enroll') {
        return await handleEnroll(request, env);
      }
      if (request.method === 'POST' && url.pathname === '/challenge') {
        return await handleChallenge(request, env);
      }
      if (request.method === 'POST' && url.pathname === '/verify') {
        return await handleVerify(request, env);
      }
      return sendJson(404, { result: 'deny', reason: 'not found' });
    } catch (error) {
      return sendJson(403, { result: 'deny', reason: error.message });
    }
  },
};
