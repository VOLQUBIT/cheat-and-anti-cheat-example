// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import fs from 'node:fs';

const args = process.argv.slice(2);
const markdown = args.includes('--markdown');
const observationPath = args.find((arg) => !arg.startsWith('--'));

if (!observationPath) {
  console.error(
    'usage: node summarize-observation.mjs <observations.jsonl> [--markdown]',
  );
  process.exit(1);
}

const rows = fs.readFileSync(observationPath, 'utf8')
  .trim()
  .split('\n')
  .filter(Boolean)
  .map((line) => JSON.parse(line));

const row = rows.findLast((entry) => entry.route !== '/enroll') ??
  rows.at(-1);
if (!row) {
  console.error('observation log is empty');
  process.exit(1);
}

const observed = row.observed ?? {};
const measurements = observed.securityMeasurements ?? {};
const features = Object.fromEntries(
  Object.entries(measurements).map(([name, value]) => [
    name,
    {
      verified: value.verified,
      source: value.source,
      reason: value.reason ?? null,
      observed: value.wbcl?.observed ?? null,
    },
  ]),
);

if (markdown) {
  console.log('| 判定キー | verified | source | 理由 |');
  console.log('| --- | --- | --- | --- |');
  for (const [name, value] of Object.entries(features)) {
    console.log(
      '| ' + name + ' | ' + value.verified + ' | ' + value.source +
      ' | ' + (value.reason ?? '') + ' |',
    );
  }
} else {
  const summary = {
    result: row.result ?? null,
    reason: row.reason ?? null,
    deviceId: row.deviceId ?? observed.deviceId ?? null,
    checkedAt: row.checkedAt ?? observed.checkedAt ?? null,
    azureAttestation: observed.azureAttestation ? {
      verified: observed.azureAttestation.verified,
      source: observed.azureAttestation.source,
      endpoint: observed.azureAttestation.endpoint,
      policyHash: observed.azureAttestation.policyHash,
      tpmRequestKeySha256: observed.azureAttestation.tpmRequestKeySha256,
      tpmRequestKeyBinding: observed.azureAttestation.tpmRequestKeyBinding,
    } : null,
    secureBoot:
      observed.posture?.tpmVerified?.secureBoot ??
      observed.eventLog?.secureBoot ??
      null,
    eventLog: observed.eventLog ? {
      eventCount: observed.eventLog.eventCount,
      eventsByPcr: observed.eventLog.eventsByPcr,
      replayCheckedPcrs: observed.eventLog.replayCheckedPcrs,
      sha256: observed.eventLog.sha256,
      secureBoot: observed.eventLog.secureBoot,
      wbcl: observed.eventLog.wbcl,
    } : null,
    features,
    posture: observed.posture ? {
      satisfied: observed.posture.satisfied,
      decisionBasis: observed.posture.decisionBasis,
      agentReported: observed.posture.agentReported ? {
        present: observed.posture.agentReported.present,
        independentlyVerified:
          observed.posture.agentReported.independentlyVerified,
        satisfied: observed.posture.agentReported.satisfied,
        failures: observed.posture.agentReported.failures,
      } : null,
    } : null,
  };
  console.log(JSON.stringify(summary, null, 2));
}
