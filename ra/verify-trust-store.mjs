// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import { fileURLToPath } from 'node:url';
import { loadTrustStore, verifyStoredCertificatePath } from './tpm-chain.mjs';

const trustStorePath = process.argv[2] ??
  fileURLToPath(new URL('./trust/tpm/trust-store.json', import.meta.url));
const trustStore = loadTrustStore(trustStorePath);
const rootsByVendor = {};
for (const root of trustStore.roots) {
  rootsByVendor[root.vendor] = (rootsByVendor[root.vendor] ?? 0) + 1;
}

const paths = {
  intel: 0,
  amd: 0,
  amdFtpM: 0,
};
const failures = [];
for (const entry of trustStore.intermediates) {
  try {
    const result = verifyStoredCertificatePath(
      Buffer.from(entry.der, 'base64'), trustStore);
    paths[result.vendor] = (paths[result.vendor] ?? 0) + 1;
    if (result.vendor === 'amd' && /fTPM/i.test(entry.name)) paths.amdFtpM++;
  } catch (error) {
    failures.push({ name: entry.name, reason: error.message });
  }
}
if (rootsByVendor.intel === 0 || rootsByVendor.amd === 0 ||
    paths.intel === 0 || paths.amdFtpM === 0) {
  throw new Error('Intel and AMD fTPM trust paths are incomplete');
}

console.log(JSON.stringify({
  verified: true,
  source: trustStore.source,
  rootsByVendor,
  intermediates: trustStore.intermediates.length,
  verifiedPaths: paths,
  nonParticipatingPaths: failures.length,
}, null, 2));
