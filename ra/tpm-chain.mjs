// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const TCG_EK_CERTIFICATE_EKU = '2.23.133.8.1';
const OID_BASIC_CONSTRAINTS = '2.5.29.19';
const OID_KEY_USAGE = '2.5.29.15';
const OID_EXTENDED_KEY_USAGE = '2.5.29.37';
const OID_CRL_DISTRIBUTION_POINTS = '2.5.29.31';
const OID_AUTHORITY_INFO_ACCESS = '1.3.6.1.5.5.7.1.1';
const OID_OCSP_ACCESS_METHOD = '1.3.6.1.5.5.7.48.1';

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function readTlv(buffer, offset, limit = buffer.length) {
  if (offset + 2 > limit) throw new Error('truncated DER value');
  const start = offset;
  const tag = buffer[offset++];
  let length = buffer[offset++];
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4 || offset + count > limit) {
      throw new Error('invalid DER length');
    }
    length = 0;
    for (let index = 0; index < count; index++) length = length * 256 + buffer[offset++];
  }
  if (offset + length > limit) throw new Error('DER value exceeds input');
  return {
    tag,
    start,
    contentStart: offset,
    contentEnd: offset + length,
    end: offset + length,
  };
}

function children(buffer, node) {
  const values = [];
  let offset = node.contentStart;
  while (offset < node.contentEnd) {
    const child = readTlv(buffer, offset, node.contentEnd);
    values.push(child);
    offset = child.end;
  }
  return values;
}

function decodeOid(bytes) {
  if (bytes.length === 0) throw new Error('empty OID');
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let value = 0;
  for (let index = 1; index < bytes.length; index++) {
    value = value * 128 + (bytes[index] & 0x7f);
    if ((bytes[index] & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

function parseBasicConstraints(buffer) {
  let node = readTlv(buffer, 0, buffer.length);
  if (node.tag !== 0x30 || node.end !== buffer.length) throw new Error('invalid BasicConstraints');
  const values = children(buffer, node);
  let ca = false;
  let pathLen = null;
  for (const value of values) {
    if (value.tag === 0x01) ca = buffer[value.contentStart] !== 0;
    if (value.tag === 0x02) pathLen = Number(BigInt('0x' +
      buffer.subarray(value.contentStart, value.contentEnd).toString('hex') || '0'));
  }
  return { ca, pathLen };
}

function parseKeyUsage(buffer) {
  const node = readTlv(buffer, 0, buffer.length);
  if (node.tag !== 0x03 || node.end !== buffer.length || node.contentEnd - node.contentStart < 2) {
    throw new Error('invalid KeyUsage');
  }
  const bits = buffer.subarray(node.contentStart + 1, node.contentEnd);
  const usage = {
    digitalSignature: false,
    nonRepudiation: false,
    keyEncipherment: false,
    dataEncipherment: false,
    keyAgreement: false,
    keyCertSign: false,
    cRLSign: false,
  };
  const names = Object.keys(usage);
  for (let bit = 0; bit < names.length; bit++) {
    const byte = bits[bit >> 3];
    if (byte !== undefined && (byte & (1 << (7 - (bit & 7)))) !== 0) usage[names[bit]] = true;
  }
  return usage;
}

function parseExtendedKeyUsage(buffer) {
  const node = readTlv(buffer, 0, buffer.length);
  if (node.tag !== 0x30 || node.end !== buffer.length) throw new Error('invalid ExtendedKeyUsage');
  return children(buffer, node).map((value) => {
    if (value.tag !== 0x06) throw new Error('invalid EKU OID');
    return decodeOid(buffer.subarray(value.contentStart, value.contentEnd));
  });
}

function parseCrlDistributionPoints(buffer) {
  const urls = [];
  function visit(node, source) {
    if (node.tag === 0x86) {
      const value = source.subarray(node.contentStart, node.contentEnd).toString('ascii');
      if (/^https?:\/\//i.test(value)) urls.push(value);
      return;
    }
    try {
      for (const child of children(source, node)) visit(child, source);
    } catch {
    }
  }
  const root = readTlv(buffer, 0, buffer.length);
  visit(root, buffer);
  return [...new Set(urls)];
}

function parseAuthorityInfoAccess(buffer) {
  const urls = [];
  const root = readTlv(buffer, 0, buffer.length);
  if (root.tag !== 0x30 || root.end !== buffer.length) return urls;
  for (const description of children(buffer, root)) {
    if (description.tag !== 0x30) continue;
    const values = children(buffer, description);
    if (values[0]?.tag !== 0x06 || values[1]?.tag !== 0x86) continue;
    const method = decodeOid(buffer.subarray(values[0].contentStart, values[0].contentEnd));
    if (method !== OID_OCSP_ACCESS_METHOD) continue;
    const url = buffer.subarray(values[1].contentStart, values[1].contentEnd).toString('ascii');
    if (/^https?:\/\//i.test(url)) urls.push(url);
  }
  return [...new Set(urls)];
}

function parseAsn1Time(buffer, node) {
  const text = buffer.subarray(node.contentStart, node.contentEnd).toString('ascii');
  let match;
  if (node.tag === 0x17) {
    match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(text);
    if (!match) throw new Error('invalid UTCTime in CRL');
    const year = Number(match[1]) >= 50
      ? 1900 + Number(match[1]) : 2000 + Number(match[1]);
    return Date.UTC(year, Number(match[2]) - 1, Number(match[3]),
      Number(match[4]), Number(match[5]), Number(match[6] ?? 0));
  }
  if (node.tag === 0x18) {
    match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(text);
    if (!match) throw new Error('invalid GeneralizedTime in CRL');
    const milliseconds = match[7] ? Number('0.' + match[7]) * 1000 : 0;
    return Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]),
      Number(match[4]), Number(match[5]), Number(match[6])) + milliseconds;
  }
  throw new Error('unexpected ASN.1 time tag in CRL');
}

function normalizeSerial(buffer) {
  const hex = buffer.toString('hex').replace(/^0+/, '') || '0';
  return hex.toUpperCase();
}

function parseX509Extensions(der) {
  const certificate = readTlv(der, 0, der.length);
  if (certificate.tag !== 0x30 || certificate.end !== der.length) {
    throw new Error('invalid X.509 certificate');
  }
  const certificateFields = children(der, certificate);
  const tbsCertificate = certificateFields[0];
  if (tbsCertificate?.tag !== 0x30) throw new Error('X.509 tbsCertificate is missing');

  const extensionWrapper = children(der, tbsCertificate).find((node) => node.tag === 0xa3);
  const extensions = {};
  if (!extensionWrapper) return extensions;
  const extensionSequence = readTlv(der, extensionWrapper.contentStart, extensionWrapper.contentEnd);
  if (extensionSequence.tag !== 0x30 || extensionSequence.end !== extensionWrapper.contentEnd) {
    throw new Error('invalid X.509 extensions');
  }
  for (const extension of children(der, extensionSequence)) {
    if (extension.tag !== 0x30) throw new Error('invalid X.509 extension');
    const fields = children(der, extension);
    if (fields[0]?.tag !== 0x06) throw new Error('X.509 extension OID is missing');
    const oid = decodeOid(der.subarray(fields[0].contentStart, fields[0].contentEnd));
    const octet = fields.find((field) => field.tag === 0x04);
    if (!octet) continue;
    const value = der.subarray(octet.contentStart, octet.contentEnd);
    if (oid === OID_BASIC_CONSTRAINTS) extensions.basicConstraints = parseBasicConstraints(value);
    if (oid === OID_KEY_USAGE) extensions.keyUsage = parseKeyUsage(value);
    if (oid === OID_EXTENDED_KEY_USAGE) extensions.extendedKeyUsage = parseExtendedKeyUsage(value);
    if (oid === OID_CRL_DISTRIBUTION_POINTS) {
      extensions.crlDistributionPoints = parseCrlDistributionPoints(value);
    }
    if (oid === OID_AUTHORITY_INFO_ACCESS) {
      extensions.ocspUrls = parseAuthorityInfoAccess(value);
    }
  }
  return extensions;
}

function parseCertificate(der) {
  const cert = new crypto.X509Certificate(der);
  const extensions = parseX509Extensions(der);
  const certificateNode = readTlv(der, 0, der.length);
  const tbsCertificate = children(der, certificateNode)[0];
  const tbsFields = children(der, tbsCertificate);
  let field = 0;
  if (tbsFields[field]?.tag === 0xa0) field++;
  field++;
  field++;
  field++;
  field++;
  const subjectNode = tbsFields[field];
  return {
    der,
    cert,
    fingerprint256: sha256Hex(der),
    subject: cert.subject ?? '',
    issuer: cert.issuer ?? '',
    validFrom: Date.parse(cert.validFrom),
    validTo: Date.parse(cert.validTo),
    ca: extensions.basicConstraints?.ca ?? cert.ca,
    pathLenConstraint: extensions.basicConstraints?.pathLen ?? null,
    keyUsage: extensions.keyUsage ?? {},
    extendedKeyUsage: extensions.extendedKeyUsage ?? [],
    crlDistributionPoints: extensions.crlDistributionPoints ?? [],
    ocspUrls: extensions.ocspUrls ?? [],
    publicKeySpki: cert.publicKey.export({ type: 'spki', format: 'der' }),
    subjectDer: der.subarray(subjectNode.start, subjectNode.end),
    serialNumber: normalizeSerial(Buffer.from(cert.serialNumber, 'hex')),
  };
}

export function loadTrustStore(path) {
  const raw = JSON.parse(fs.readFileSync(path, 'utf8'));
  const roots = raw.roots.map((entry) => ({
    ...entry,
    parsed: parseCertificate(Buffer.from(entry.der, 'base64')),
  }));
  const intermediates = raw.intermediates.map((entry) => ({
    ...entry,
    parsed: parseCertificate(Buffer.from(entry.der, 'base64')),
  }));
  return {
    source: raw.source,
    roots,
    rootsByFingerprint: new Map(roots.map((entry) => [entry.sha256, entry])),
    intermediates,
  };
}

function checkValidity(certificate, now) {
  if (now < certificate.validFrom || now > certificate.validTo) {
    throw new Error('certificate is outside its validity period: ' + certificate.subject);
  }
}

function checkCa(certificate, now) {
  checkValidity(certificate, now);
  if (!certificate.ca) throw new Error('certificate is not a CA: ' + certificate.subject);
  if (!certificate.keyUsage.keyCertSign) {
    throw new Error('CA keyUsage lacks keyCertSign: ' + certificate.subject);
  }
}

function checkPathLengths(chain) {
  for (let index = 1; index < chain.length; index++) {
    const ca = chain[index].parsed;
    const subordinateCAs = index - 1;
    if (ca.pathLenConstraint !== null && subordinateCAs > ca.pathLenConstraint) {
      throw new Error('pathLenConstraint exceeded: ' + ca.subject);
    }
  }
}

function parseCrl(der) {
  const certificateList = readTlv(der, 0, der.length);
  if (certificateList.tag !== 0x30 || certificateList.end !== der.length) {
    throw new Error('invalid CRL DER');
  }
  const listFields = children(der, certificateList);
  if (listFields.length !== 3) throw new Error('invalid CRL structure');
  const tbsCertificateList = listFields[0];
  const signatureAlgorithm = listFields[1];
  const signatureValue = listFields[2];
  if (tbsCertificateList.tag !== 0x30 || signatureAlgorithm.tag !== 0x30 ||
      signatureValue.tag !== 0x03) {
    throw new Error('invalid CRL fields');
  }

  const tbsFields = children(der, tbsCertificateList);
  let field = 0;
  if (tbsFields[field]?.tag === 0x02) field++;
  const innerAlgorithm = tbsFields[field++];
  const issuerNode = tbsFields[field++];
  const thisUpdateNode = tbsFields[field++];
  if (!innerAlgorithm || !issuerNode || !thisUpdateNode) throw new Error('short CRL');
  let nextUpdate = null;
  if (tbsFields[field]?.tag === 0x17 || tbsFields[field]?.tag === 0x18) {
    nextUpdate = parseAsn1Time(der, tbsFields[field++]);
  }
  const revoked = new Set();
  if (tbsFields[field]?.tag === 0x30) {
    for (const entry of children(der, tbsFields[field++])) {
      const values = children(der, entry);
      if (values[0]?.tag !== 0x02) throw new Error('invalid revoked certificate entry');
      revoked.add(normalizeSerial(der.subarray(values[0].contentStart, values[0].contentEnd)));
    }
  }

  const signatureOidNode = children(der, signatureAlgorithm)[0];
  const innerOidNode = children(der, innerAlgorithm)[0];
  if (signatureOidNode?.tag !== 0x06 || innerOidNode?.tag !== 0x06) {
    throw new Error('CRL signature algorithm is missing');
  }
  const signatureOid = decodeOid(der.subarray(signatureOidNode.contentStart,
    signatureOidNode.contentEnd));
  const innerOid = decodeOid(der.subarray(innerOidNode.contentStart, innerOidNode.contentEnd));
  if (signatureOid !== innerOid) throw new Error('CRL signature algorithm mismatch');
  return {
    tbsDer: der.subarray(tbsCertificateList.start, tbsCertificateList.end),
    issuerDer: der.subarray(issuerNode.start, issuerNode.end),
    thisUpdate: parseAsn1Time(der, thisUpdateNode),
    nextUpdate,
    revoked,
    signatureOid,
    signature: der.subarray(signatureValue.contentStart + 1, signatureValue.contentEnd),
    fingerprint256: sha256Hex(der),
    der,
  };
}

const CRL_SIGNATURE_ALGORITHMS = new Map([
  ['1.2.840.113549.1.1.11', { hash: 'sha256', rsa: true }],
  ['1.2.840.113549.1.1.12', { hash: 'sha384', rsa: true }],
  ['1.2.840.113549.1.1.13', { hash: 'sha512', rsa: true }],
  ['1.2.840.10045.4.3.2', { hash: 'sha256', rsa: false }],
  ['1.2.840.10045.4.3.3', { hash: 'sha384', rsa: false }],
  ['1.2.840.10045.4.3.4', { hash: 'sha512', rsa: false }],
]);

function verifyCrlSignature(crl, issuerCertificate) {
  const algorithm = CRL_SIGNATURE_ALGORITHMS.get(crl.signatureOid);
  if (!algorithm) throw new Error('unsupported CRL signature algorithm: ' + crl.signatureOid);
  const key = algorithm.rsa
    ? { key: issuerCertificate.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }
    : issuerCertificate.publicKey;
  if (!crypto.verify(algorithm.hash, crl.tbsDer, key, crl.signature)) {
    throw new Error('CRL signature verification failed');
  }
}

function checkCrlForCertificate(crlDer, certificate, issuerCertificate, now) {
  const crl = parseCrl(crlDer);
  if (!crl.issuerDer.equals(issuerCertificate.subjectDer)) {
    throw new Error('CRL issuer does not match certificate issuer');
  }
  verifyCrlSignature(crl, issuerCertificate.cert);
  const skew = 5 * 60 * 1000;
  if (now + skew < crl.thisUpdate) throw new Error('CRL thisUpdate is in the future');
  if (crl.nextUpdate === null) throw new Error('CRL has no nextUpdate');
  if (now - skew > crl.nextUpdate) throw new Error('CRL is stale');
  if (crl.revoked.has(certificate.serialNumber)) {
    throw new Error('certificate is revoked: ' + certificate.subject);
  }
  return crl;
}

function verifyRevocationWithCrls(chain, crlEntries, now, fetchFailures = {}) {
  const checks = [];
  for (let index = 0; index < chain.length - 1; index++) {
    const certificate = chain[index].parsed;
    const issuer = chain[index + 1].parsed;
    let accepted = null;
    const failures = [];
    for (const entry of crlEntries) {
      try {
        const crl = checkCrlForCertificate(
          Buffer.from(entry.der, 'base64'), certificate, issuer, now);
        accepted = {
          url: entry.url,
          sha256: crl.fingerprint256,
          thisUpdate: new Date(crl.thisUpdate).toISOString(),
          nextUpdate: new Date(crl.nextUpdate).toISOString(),
        };
        break;
      } catch (error) {
        if (error.message.startsWith('certificate is revoked')) throw error;
        failures.push(error.message);
      }
    }
    if (accepted) {
      checks.push({
        subject: certificate.subject || '(empty subject)',
        serialNumber: certificate.serialNumber,
        status: 'good',
        ...accepted,
      });
    } else {
      const fetchReason = Array.isArray(fetchFailures[index])
        ? fetchFailures[index].map((failure) => failure.url + ': ' + failure.reason).join('; ')
        : null;
      const reason = fetchReason ?? failures[0] ?? 'no CRL was available';
      checks.push({
        subject: certificate.subject || '(empty subject)',
        serialNumber: certificate.serialNumber,
        status: 'unavailable',
        reason,
      });
    }
  }
  return {
    checkedAt: new Date(now).toISOString(),
    complete: checks.every((check) => check.status === 'good'),
    checks,
  };
}

const crlCache = new Map();

async function fetchCrl(url) {
  const cached = crlCache.get(url);
  if (cached && Date.now() - cached.fetchedAt < 5 * 60 * 1000) return cached.der;
  const response = await fetch(url, {
    redirect: 'follow',
    signal: AbortSignal.timeout(8000),
    headers: { accept: 'application/pkix-crl, application/octet-stream, */*' },
  });
  if (!response.ok) throw new Error('HTTP ' + response.status);
  const der = Buffer.from(await response.arrayBuffer());
  if (der.length === 0 || der.length > 8 * 1024 * 1024) throw new Error('invalid CRL size');
  crlCache.set(url, { fetchedAt: Date.now(), der });
  return der;
}

async function fetchOcspResponse(url, requestDer) {
  const encoded = encodeURIComponent(requestDer.toString('base64'));
  const attempts = [
    () => fetch(url, {
      method: 'POST',
      redirect: 'follow',
      signal: AbortSignal.timeout(8000),
      headers: {
        'content-type': 'application/ocsp-request',
        accept: 'application/ocsp-response',
      },
      body: requestDer,
    }),
    () => fetch(url.replace(/\/$/, '') + '/' + encoded, {
      redirect: 'follow',
      signal: AbortSignal.timeout(8000),
      headers: { accept: 'application/ocsp-response' },
    }),
  ];
  const failures = [];
  for (const attempt of attempts) {
    try {
      const response = await attempt();
      if (!response.ok) {
        failures.push('HTTP ' + response.status);
        continue;
      }
      const der = Buffer.from(await response.arrayBuffer());
      if (der.length === 0 || der.length > 1024 * 1024) {
        failures.push('invalid OCSP response size');
        continue;
      }
      return { der, failures };
    } catch (error) {
      failures.push(error.message);
    }
  }
  throw new Error(failures.join('; ') || 'OCSP request failed');
}

function verifyOcspWithOpenSsl(certificate, issuer, rootCertificate, validators,
                               responseDer, requestDer) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ra-ocsp-'));
  try {
    const certPath = path.join(directory, 'cert.pem');
    const issuerPath = path.join(directory, 'issuer.pem');
    const rootPath = path.join(directory, 'root.pem');
    const validatorsPath = path.join(directory, 'validators.pem');
    const requestPath = path.join(directory, 'request.der');
    const responsePath = path.join(directory, 'response.der');
    fs.writeFileSync(certPath, certificate.cert.toString());
    fs.writeFileSync(issuerPath, issuer.cert.toString());
    fs.writeFileSync(rootPath, rootCertificate.cert.toString());
    fs.writeFileSync(validatorsPath,
      validators.map((entry) => entry.parsed.cert.toString()).join(''));
    fs.writeFileSync(requestPath, requestDer);
    fs.writeFileSync(responsePath, responseDer);

    const output = execFileSync('openssl', [
      'ocsp', '-reqin', requestPath, '-respin', responsePath,
      '-CAfile', rootPath, '-VAfile', validatorsPath,
      '-issuer', issuerPath, '-cert', certPath,
    ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    if (!/Response verify OK/.test(output)) {
      throw new Error('OpenSSL did not verify the OCSP response');
    }
    if (/WARNING: Status times invalid/.test(output)) {
      throw new Error('OCSP response status time is invalid or stale');
    }
    if (/cert status:\s*revoked/.test(output)) {
      throw new Error('certificate is revoked: ' + certificate.subject);
    }
    if (!/cert status:\s*good/.test(output)) {
      throw new Error('OCSP certificate status is not good');
    }
    return { verifiedAt: new Date().toISOString(), openssl: 'verified' };
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

async function verifyOcspForCertificate(chain, index, now) {
  const certificate = chain[index].parsed;
  const issuer = chain[index + 1].parsed;
  const rootCertificate = chain[chain.length - 1].parsed;
  const validators = chain.slice(1);
  const failures = [];
  for (const url of certificate.ocspUrls) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ra-ocsp-request-'));
    try {
      const certPath = path.join(directory, 'cert.pem');
      const issuerPath = path.join(directory, 'issuer.pem');
      const requestPath = path.join(directory, 'request.der');
      fs.writeFileSync(certPath, certificate.cert.toString());
      fs.writeFileSync(issuerPath, issuer.cert.toString());
      execFileSync('openssl', [
        'ocsp', '-issuer', issuerPath, '-cert', certPath, '-reqout', requestPath,
      ], { stdio: ['ignore', 'pipe', 'pipe'] });
      const requestDer = fs.readFileSync(requestPath);
      const { der } = await fetchOcspResponse(url, requestDer);
      const verification = verifyOcspWithOpenSsl(
        certificate, issuer, rootCertificate, validators, der, requestDer);
      return {
        url,
        responseSha256: sha256Hex(der),
        ...verification,
      };
    } catch (error) {
      if (error.message.startsWith('certificate is revoked')) throw error;
      failures.push(url + ': ' + error.message);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  }
  throw new Error(failures.join('; ') || 'no OCSP responder is configured');
}

export async function verifyRevocation(chain, { now = Date.now() } = {}) {
  const crls = [];
  const seenUrls = new Set();
  const fetchFailures = {};
  for (let index = 0; index < chain.length - 1; index++) {
    const certificate = chain[index].parsed;
    for (const url of certificate.crlDistributionPoints) {
      if (seenUrls.has(url)) continue;
      seenUrls.add(url);
      try {
        const der = await fetchCrl(url);
        crls.push({ url, derBase64: der.toString('base64') });
      } catch (error) {
        if (!fetchFailures[index]) fetchFailures[index] = [];
        fetchFailures[index].push({ url, reason: error.message });
      }
    }
  }
  const entries = crls.map((entry) => ({
    url: entry.url,
    der: entry.derBase64,
  }));
  const result = verifyRevocationWithCrls(chain, entries, now, fetchFailures);
  const ocspResponses = [];
  for (let index = 0; index < result.checks.length; index++) {
    if (result.checks[index].status === 'good') continue;
    const certificate = chain[index].parsed;
    if (certificate.ocspUrls.length === 0) continue;
    try {
      const ocsp = await verifyOcspForCertificate(chain, index, now);
      result.checks[index] = {
        subject: certificate.subject || '(empty subject)',
        serialNumber: certificate.serialNumber,
        status: 'good',
        method: 'ocsp',
        ...ocsp,
      };
      ocspResponses.push({ index, ...ocsp });
    } catch (error) {
      if (error.message.startsWith('certificate is revoked')) throw error;
      result.checks[index].ocspReason = error.message;
    }
  }
  result.complete = result.checks.every((check) => check.status === 'good');
  if (!result.complete) {
    const failed = result.checks.find((check) => check.status !== 'good');
    throw new Error('revocation check failed for ' + failed.serialNumber + ': ' + failed.reason);
  }
  return {
    ...result,
    crls,
    fetchFailures,
    ocspResponses,
  };
}

export function verifyStoredRevocation(chain, storedRevocation, { now = Date.now() } = {}) {
  const entries = Array.isArray(storedRevocation?.crls)
    ? storedRevocation.crls.map((entry) => ({ url: entry.url, der: entry.derBase64 }))
    : [];
  const result = verifyRevocationWithCrls(
    chain, entries, now, storedRevocation?.fetchFailures ?? {});
  for (const ocsp of storedRevocation?.ocspResponses ?? []) {
    if (!Number.isInteger(ocsp.index) || result.checks[ocsp.index]?.status === 'good') continue;
    const verifiedAt = Date.parse(ocsp.verifiedAt);
    if (!Number.isFinite(verifiedAt) || now - verifiedAt > 24 * 60 * 60 * 1000) continue;
    result.checks[ocsp.index] = {
      subject: result.checks[ocsp.index].subject,
      serialNumber: result.checks[ocsp.index].serialNumber,
      status: 'good',
      method: 'ocsp',
      url: ocsp.url,
      responseSha256: ocsp.responseSha256,
      verifiedAt: ocsp.verifiedAt,
    };
  }
  result.complete = result.checks.every((check) => check.status === 'good');
  if (!result.complete) {
    const failed = result.checks.find((check) => check.status !== 'good');
    throw new Error('revocation check failed for ' + failed.serialNumber + ': ' + failed.reason);
  }
  return result;
}

function buildPinnedChain(leaf, suppliedIntermediates, trustStore, now) {
  const candidateMap = new Map();
  for (const root of trustStore.roots) {
    candidateMap.set(root.sha256, root);
  }
  for (const entry of [...trustStore.intermediates, ...suppliedIntermediates]) {
    candidateMap.set(entry.parsed.fingerprint256, {
      ...entry,
      parsed: entry.parsed ?? parseCertificate(entry.der ?? entry),
    });
  }

  const visited = new Set([leaf.fingerprint256]);
  function walk(current, chain) {
    if (chain.length > 7) return null;
    for (const candidate of candidateMap.values()) {
      const parent = candidate.parsed;
      if (parent.subject !== current.issuer) continue;
      try {
        checkCa(parent, now);
        if (!current.cert.verify(parent.cert.publicKey)) continue;
      } catch {
        continue;
      }
      const root = trustStore.rootsByFingerprint.get(parent.fingerprint256);
      if (root) return [...chain, root];
      if (visited.has(parent.fingerprint256)) continue;
      visited.add(parent.fingerprint256);
      const result = walk(parent, [...chain, candidate]);
      visited.delete(parent.fingerprint256);
      if (result) return result;
    }
    return null;
  }
  return walk(leaf, [{ parsed: leaf }]);
}

export function verifyStoredCertificatePath(der, trustStore, now = Date.now()) {
  const leaf = parseCertificate(der);
  checkValidity(leaf, now);
  const chain = buildPinnedChain(leaf, [], trustStore, now);
  if (!chain) throw new Error('certificate does not chain to a pinned TPM root');
  checkPathLengths(chain);
  const root = chain[chain.length - 1];
  return {
    vendor: root.vendor,
    rootName: root.name,
    rootFingerprint256: root.sha256,
    leafFingerprint256: leaf.fingerprint256,
    chainFingerprints256: chain.map((entry) => entry.parsed.fingerprint256),
    leafSubject: leaf.subject,
    leafIssuer: leaf.issuer,
  };
}

export function verifyEkCertificateChain(leafDers, suppliedIntermediateDers, trustStore,
                                          now = Date.now()) {
  const suppliedIntermediates = suppliedIntermediateDers.map((der) => parseCertificate(der));
  const failures = [];
  for (const leafDer of leafDers) {
    try {
      const leaf = parseCertificate(leafDer);
      checkValidity(leaf, now);
      if (leaf.ca) throw new Error('EK leaf certificate must not be a CA');
      if (!leaf.extendedKeyUsage.includes(TCG_EK_CERTIFICATE_EKU)) {
        throw new Error('EK certificate lacks TCG EK EKU ' + TCG_EK_CERTIFICATE_EKU);
      }
      const keyType = leaf.cert.publicKey.asymmetricKeyType;
      if (keyType === 'rsa' && !leaf.keyUsage.keyEncipherment) {
        throw new Error('RSA EK certificate lacks keyEncipherment');
      }
      if (keyType === 'ec' && !leaf.keyUsage.keyAgreement && !leaf.keyUsage.keyEncipherment) {
        throw new Error('ECC EK certificate lacks key usage');
      }

      const chain = buildPinnedChain(leaf, suppliedIntermediates, trustStore, now);
      if (!chain) throw new Error('EK certificate does not chain to a pinned Intel/AMD root');
      checkPathLengths(chain);
      const root = chain[chain.length - 1];
      return {
        vendor: root.vendor,
        rootName: root.name,
        rootFingerprint256: root.sha256,
        leafFingerprint256: leaf.fingerprint256,
        chainFingerprints256: chain.map((entry) => entry.parsed.fingerprint256),
        leafSubject: leaf.subject,
        leafIssuer: leaf.issuer,
        leafPublicKeySpki: leaf.publicKeySpki,
        certificate: leaf.cert,
        keyType,
        chain,
      };
    } catch (error) {
      failures.push(error.message);
    }
  }
  throw new Error('no EK certificate satisfies the Intel/AMD trust policy' +
    (failures.length ? ': ' + failures.join('; ') : ''));
}

function rsaPublicBlobToSpki(blob) {
  if (blob.length < 24) throw new Error('EK public blob is too short');
  const magic = blob.readUInt32LE(0);
  if (magic !== 0x31415352) {
    throw new Error('unsupported EK public blob magic 0x' + magic.toString(16));
  }
  const bitLength = blob.readUInt32LE(4);
  const exponentLength = blob.readUInt32LE(8);
  const modulusLength = blob.readUInt32LE(12);
  const prime1Length = blob.readUInt32LE(16);
  const prime2Length = blob.readUInt32LE(20);
  if (bitLength < 2048 || exponentLength === 0 || modulusLength === 0 ||
      prime1Length !== 0 || prime2Length !== 0 ||
      24 + exponentLength + modulusLength !== blob.length) {
    throw new Error('invalid BCRYPT_RSAKEY_BLOB public key');
  }
  const exponentBytes = blob.subarray(24, 24 + exponentLength);
  const modulusBytes = blob.subarray(24 + exponentLength);
  const exponent = BigInt('0x' + exponentBytes.toString('hex'));
  const modulus = BigInt('0x' + modulusBytes.toString('hex'));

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
  const derInteger = (value) => {
    const bytes = [];
    while (value > 0n) {
      bytes.unshift(Number(value & 0xffn));
      value >>= 8n;
    }
    if (bytes.length === 0) bytes.push(0);
    if (bytes[0] & 0x80) bytes.unshift(0);
    return der(0x02, Buffer.from(bytes));
  };
  const sequence = (...parts) => der(0x30, Buffer.concat(parts));
  const rsaPublicKey = sequence(derInteger(modulus), derInteger(exponent));
  const algorithm = sequence(
    Buffer.from('06092a864886f70d010101', 'hex'),
    Buffer.from('0500', 'hex'),
  );
  return sequence(algorithm, der(0x03, Buffer.concat([Buffer.from([0]), rsaPublicKey])));
}

export function verifyEkPublicKeyMatch(chainResult, ekPublicBlob) {
  if (chainResult.keyType !== 'rsa') {
    throw new Error('only RSA EK public blobs are currently supported');
  }
  const spki = rsaPublicBlobToSpki(ekPublicBlob);
  if (!crypto.timingSafeEqual(spki, chainResult.leafPublicKeySpki)) {
    throw new Error('EK certificate public key does not match the TPM EK public blob');
  }
  return {
    algorithm: 'RSA',
    keyBits: ekPublicBlob.readUInt32LE(4),
    spkiSha256: sha256Hex(spki),
  };
}

export function verifyEkEnrollment({
  leafDers,
  intermediateDers = [],
  ekPublicBlob,
  trustStore,
  now = Date.now(),
}) {
  const chain = verifyEkCertificateChain(leafDers, intermediateDers, trustStore, now);
  const publicKey = verifyEkPublicKeyMatch(chain, ekPublicBlob);
  const result = {
    vendor: chain.vendor,
    rootName: chain.rootName,
    rootFingerprint256: chain.rootFingerprint256,
    leafFingerprint256: chain.leafFingerprint256,
    chainFingerprints256: chain.chainFingerprints256,
    leafSubject: chain.leafSubject,
    leafIssuer: chain.leafIssuer,
    ekPublicKey: publicKey,
  };
  Object.defineProperty(result, 'chain', { value: chain.chain, enumerable: false });
  return result;
}
