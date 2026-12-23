// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import fs from 'node:fs';
import path from 'node:path';
import { requiredSecurityMeasurementFeatures } from './measurement-policy.mjs';

const [baselinePath, outputDirectory] = process.argv.slice(2);
if (!baselinePath || !outputDirectory) {
  console.error('usage: node generate-baseline-policies.mjs <baseline.json> <outputDir>');
  process.exit(1);
}

const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
const isHex = (value, size) =>
  typeof value === 'string' && new RegExp('^[0-9a-f]{' + size + '}$').test(value);
if (!baseline.pcrValues || !isHex(baseline.srtmLogSha256, 64)) {
  throw new Error('baseline PCR values or SRTM log hash are malformed');
}
const pcrPolicy = {};
const measuredPcrs = {};
for (let pcr = 0; pcr < 24; pcr++) {
  const value = baseline.pcrValues[String(pcr)];
  if (!isHex(value, 64)) throw new Error('baseline PCR ' + pcr + ' is missing');
  pcrPolicy[String(pcr)] = [value];
  measuredPcrs[String(pcr)] = [value];
}
if (baseline.drtmAvailable === true && !isHex(baseline.drtmLogSha256, 64)) {
  throw new Error('baseline DRTM log hash is malformed');
}
const drtmPcrs = Object.fromEntries(
  [17, 18, 19, 20, 21, 22].map((pcr) => [
    String(pcr),
    [baseline.pcrValues[String(pcr)]],
  ]));
const features = requiredSecurityMeasurementFeatures;
const securityPolicy = {};
for (const feature of features) {
  securityPolicy[feature] = {
    allowedSrtmLogSha256: [baseline.srtmLogSha256],
    allowedPcr: measuredPcrs,
  };
  if (baseline.drtmAvailable === true) {
    securityPolicy[feature].allowedDrtmLogSha256 = [baseline.drtmLogSha256];
    securityPolicy[feature].allowedDrtmPcr = drtmPcrs;
  }
}

fs.mkdirSync(outputDirectory, { recursive: true });
const write = (name, value) => {
  fs.writeFileSync(
    path.join(outputDirectory, name),
    JSON.stringify(value, null, 2) + '\n',
    'utf8',
  );
};
write('pcr_policy.json', pcrPolicy);
write('secure_boot_policy.json', {
  pcr: 7,
  allowedSha256: [baseline.pcrValues['7']],
});
write('security_measurement_policy.json', securityPolicy);
console.log('baseline policies written to ' + outputDirectory);
