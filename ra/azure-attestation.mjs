// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import crypto from 'node:crypto';

const metadataCache = new Map();
const maxTokenLength = 512 * 1024;
const base64UrlPattern = /^[A-Za-z0-9_-]+$/;

function decodeJsonPart(value) {
  try {
    return JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
  } catch {
    throw new Error('Azure Attestation token contains malformed JSON');
  }
}

export function computeAzurePolicyHash(policyText) {
  const encodedPolicy = Buffer.from(policyText, 'utf8').toString('base64url');
  return crypto.createHash('sha256')
    .update(Buffer.from(encodedPolicy, 'utf8')).digest('base64url');
}

function decodeBase64Url(value, label) {
  if (typeof value !== 'string' || value.length === 0 ||
      value.length > 8192 || !base64UrlPattern.test(value)) {
    throw new Error(label + ' is missing or malformed');
  }
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.length === 0 || decoded.toString('base64url') !== value) {
    throw new Error(label + ' is missing or malformed');
  }
  return decoded;
}

function parseRsaJwk(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      value.kty !== 'RSA') {
    throw new Error(label + ' is not an RSA JWK');
  }
  const modulus = decodeBase64Url(value.n, label + ' modulus');
  const exponent = decodeBase64Url(value.e, label + ' exponent');
  if (modulus.length !== 256 ||
      !exponent.equals(Buffer.from('010001', 'hex'))) {
    throw new Error(label + ' is not a 2048-bit RSA key with exponent 65537');
  }
  return { kty: 'RSA', n: value.n, e: value.e };
}

export function computeTpmRequestKeySha256(jwk) {
  const normalized = parseRsaJwk(jwk, 'TPM request key');
  return crypto.createHash('sha256')
    .update(Buffer.from(JSON.stringify(normalized), 'utf8'))
    .digest('hex');
}

async function getSigningKeys(endpoint) {
  const normalized = endpoint.replace(/\/$/, '');
  const cached = metadataCache.get(normalized);
  if (cached && cached.expiresAt > Date.now()) return cached.keys;

  const metadataUrl = normalized + '/.well-known/openid-configuration';
  const response = await fetch(metadataUrl, {
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) {
    throw new Error('Azure Attestation metadata returned HTTP ' + response.status);
  }
  const metadata = await response.json();
  if (metadata.issuer !== normalized ||
      metadata.jwks_uri !== normalized + '/certs' ||
      !Array.isArray(metadata.id_token_signing_alg_values_supported) ||
      !metadata.id_token_signing_alg_values_supported.includes('RS256')) {
    throw new Error('Azure Attestation metadata does not match the pinned endpoint');
  }
  const keysResponse = await fetch(metadata.jwks_uri, {
    signal: AbortSignal.timeout(10000),
  });
  if (!keysResponse.ok) {
    throw new Error('Azure Attestation signing keys returned HTTP ' + keysResponse.status);
  }
  const keys = await keysResponse.json();
  if (!Array.isArray(keys.keys) || keys.keys.length === 0) {
    throw new Error('Azure Attestation returned no signing keys');
  }
  metadataCache.set(normalized, {
    expiresAt: Date.now() + 60 * 60 * 1000,
    keys: keys.keys,
  });
  return keys.keys;
}

export async function verifyAzureAttestationToken(token, {
  endpoint,
  expectedRelyingPartyDataHex,
  expectedPolicyHash,
  expectedTpmRequestKeySha256,
  now = Date.now(),
} = {}) {
  if (typeof token !== 'string' || token.length === 0 || token.length > maxTokenLength) {
    throw new Error('Azure Attestation token is missing or too large');
  }
  const normalizedEndpoint = String(endpoint ?? '').replace(/\/$/, '');
  if (!/^https:\/\/[A-Za-z0-9.-]+\.attest\.azure\.net$/.test(normalizedEndpoint)) {
    throw new Error('Azure Attestation endpoint is malformed');
  }
  if (!/^(?:[0-9a-f]{2}){32,128}$/.test(String(expectedRelyingPartyDataHex ?? ''))) {
    throw new Error('expected Azure Attestation relying-party data is malformed');
  }
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Azure Attestation JWT has an invalid format');
  const header = decodeJsonPart(parts[0]);
  const claims = decodeJsonPart(parts[1]);
  const signature = Buffer.from(parts[2], 'base64url');
  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Azure Attestation JWT is not RS256 with a key ID');
  }
  if (header.jku !== undefined &&
      header.jku !== normalizedEndpoint + '/certs') {
    throw new Error('Azure Attestation JWT jku does not match the pinned endpoint');
  }
  const keys = await getSigningKeys(normalizedEndpoint);
  const signingKey = keys.find((key) =>
    key.kid === header.kid && key.kty === 'RSA' && key.alg === 'RS256');
  if (!signingKey) throw new Error('Azure Attestation signing key was not found');

  let publicKey;
  if (Array.isArray(signingKey.x5c) && signingKey.x5c.length > 0) {
    publicKey = new crypto.X509Certificate(
      Buffer.from(signingKey.x5c[0], 'base64')).publicKey;
  } else {
    publicKey = crypto.createPublicKey({ key: signingKey, format: 'jwk' });
  }
  const valid = crypto.verify(
    'sha256',
    Buffer.from(parts[0] + '.' + parts[1], 'ascii'),
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
    signature,
  );
  if (!valid) throw new Error('Azure Attestation JWT signature is invalid');

  const current = Math.floor(now / 1000);
  const skew = 60;
  if (claims.iss !== normalizedEndpoint) {
    throw new Error('Azure Attestation JWT issuer mismatch');
  }
  if (!Number.isInteger(claims.nbf) || claims.nbf > current + skew ||
      !Number.isInteger(claims.exp) || claims.exp <= current - skew) {
    throw new Error('Azure Attestation JWT is outside its validity window');
  }

  const expectedNonce = Buffer.from(expectedRelyingPartyDataHex, 'hex');
  const rpDataNames = [];
  for (const claimName of ['rp_data', 'nonce']) {
    if (claims[claimName] === undefined) continue;
    const decoded = decodeBase64Url(
      claims[claimName], 'Azure Attestation ' + claimName);
    if (!decoded.equals(expectedNonce)) {
      throw new Error(
        'Azure Attestation JWT ' + claimName + ' does not match the challenge');
    }
    rpDataNames.push(claimName);
  }
  if (rpDataNames.length === 0) {
    throw new Error('Azure Attestation JWT has no relying-party data');
  }

  if (typeof claims.x_ms_policy_hash !== 'string' &&
      typeof claims['x-ms-policy-hash'] !== 'string') {
    throw new Error('Azure Attestation token has no policy hash');
  }
  const policyHash = claims['x-ms-policy-hash'] ?? claims.x_ms_policy_hash;
  if (expectedPolicyHash && policyHash !== expectedPolicyHash) {
    throw new Error('Azure Attestation policy hash mismatch');
  }

  const requestKeyClaim = claims['x-ms-tpm-request-key'];
  if (!requestKeyClaim || typeof requestKeyClaim !== 'object' ||
      Array.isArray(requestKeyClaim)) {
    throw new Error('Azure Attestation token has no TPM request-key claim');
  }
  const requestKeyJwk = parseRsaJwk(
    requestKeyClaim.jwk, 'Azure TPM request key');
  const confirmationJwk = parseRsaJwk(
    claims.cnf?.jwk, 'Azure Attestation confirmation key');
  if (confirmationJwk.n !== requestKeyJwk.n ||
      confirmationJwk.e !== requestKeyJwk.e) {
    throw new Error(
      'Azure Attestation confirmation key does not match the TPM request key');
  }

  const certify = requestKeyClaim.info?.tpm_certify;
  if (!certify || typeof certify !== 'object' || Array.isArray(certify)) {
    throw new Error(
      'Azure Attestation request key is not certified by a TPM AIK');
  }
  if (certify.name_alg !== 11) {
    throw new Error(
      'Azure Attestation request key does not use a SHA-256 TPM Name');
  }
  if (!Number.isSafeInteger(certify.obj_attr) || certify.obj_attr < 0) {
    throw new Error('Azure Attestation request key attributes are malformed');
  }
  const requiredAttributes = 0x00000002 | 0x00000010 |
    0x00000020 | 0x00040000;
  if ((certify.obj_attr & requiredAttributes) !== requiredAttributes) {
    throw new Error(
      'Azure Attestation request key is not a fixed, private, signing TPM key');
  }
  const authPolicy = decodeBase64Url(
    certify.auth_policy, 'Azure Attestation request-key authorization policy');
  if (authPolicy.length !== 32) {
    throw new Error(
      'Azure Attestation request-key authorization policy is malformed');
  }

  const tpmRequestKeySha256 = computeTpmRequestKeySha256(requestKeyJwk);
  if (expectedTpmRequestKeySha256 &&
      tpmRequestKeySha256 !== String(expectedTpmRequestKeySha256).toLowerCase()) {
    throw new Error('Azure Attestation TPM request-key identity mismatch');
  }

  return {
    verified: true,
    source: 'microsoft-azure-attestation',
    endpoint: normalizedEndpoint,
    issuer: claims.iss,
    signingKeyId: header.kid,
    policyHash,
    attestationType: claims['x-ms-attestation-type'] ?? null,
    tpmRequestKeySha256,
    tpmRequestKeyBinding: 'tpm_certify',
    tpmRequestKeyNameAlg: certify.name_alg,
    tpmRequestKeyObjectAttributes: certify.obj_attr,
    rpData: expectedNonce.toString('hex'),
    claims: {
      relyingPartyDataClaims: rpDataNames,
      tpmRequestKeySha256,
      tpmRequestKeyBinding: 'tpm_certify',
      tpmRequestKeyNameAlg: certify.name_alg,
      tpmRequestKeyObjectAttributes: certify.obj_attr,
    },
    tokenSha256: crypto.createHash('sha256').update(token).digest('hex'),
  };
}
