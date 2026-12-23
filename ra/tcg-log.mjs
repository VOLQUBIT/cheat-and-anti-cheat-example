// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import crypto from 'node:crypto';

const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
const sha256Hex = (data) => sha256(data).toString('hex');

class LeReader {
  constructor(buffer) {
    this.buffer = buffer;
    this.offset = 0;
  }
  take(size) {
    if (!Number.isSafeInteger(size) || size < 0 || this.offset + size > this.buffer.length) {
      throw new Error('truncated TCG event');
    }
    const value = this.buffer.subarray(this.offset, this.offset + size);
    this.offset += size;
    return value;
  }
  u8() { return this.take(1)[0]; }
  u16() { return this.take(2).readUInt16LE(0); }
  u32() { return this.take(4).readUInt32LE(0); }
  u64() { return this.take(8).readBigUInt64LE(0); }
  done() { return this.offset === this.buffer.length; }
}

function parseSpecId(event) {
  const reader = new LeReader(event);
  if (!reader.take(16).equals(Buffer.from('Spec ID Event03\0', 'ascii'))) {
    throw new Error('TCG log does not start with Spec ID Event03');
  }
  const platformClass = reader.u32();
  const specVersionMinor = reader.u8();
  const specVersionMajor = reader.u8();
  const specErrata = reader.u8();
  const uintnSize = reader.u8();
  const algorithmCount = reader.u32();
  if (algorithmCount === 0 || algorithmCount > 32) {
    throw new Error('invalid TCG algorithm count');
  }
  const digestSizes = new Map();
  for (let index = 0; index < algorithmCount; index++) {
    const algorithm = reader.u16();
    const size = reader.u16();
    if (size === 0 || size > 64 || digestSizes.has(algorithm)) {
      throw new Error('invalid TCG digest entry');
    }
    digestSizes.set(algorithm, size);
  }
  const vendorSize = reader.u8();
  reader.take(vendorSize);
  if (!reader.done()) throw new Error('trailing data in Spec ID Event03');
  if (specVersionMajor !== 2) throw new Error('TCG log is not PC Client spec v2');
  if (!digestSizes.has(0x000b) || digestSizes.get(0x000b) !== 32) {
    throw new Error('TCG log has no SHA-256 digest size');
  }
  return {
    platformClass,
    specVersionMinor,
    specVersionMajor,
    specErrata,
    uintnSize,
    algorithms: [...digestSizes].map(([algorithm, size]) => ({ algorithm, size })),
    digestSizes,
  };
}

function filePathFromDevicePath(devicePath) {
  let path = '';
  for (let offset = 0; offset + 4 <= devicePath.length;) {
    const type = devicePath[offset];
    const subType = devicePath[offset + 1];
    const length = devicePath[offset + 2] | (devicePath[offset + 3] << 8);
    if (length < 4 || offset + length > devicePath.length || type === 0x7f) break;
    if (type === 0x04 && subType === 0x04) {
      const node = devicePath.subarray(offset + 4, offset + length)
        .toString('utf16le').replace(/\0+$/, '');
      if (path && !path.endsWith('\\') && node && !node.startsWith('\\')) path += '\\';
      path += node;
    }
    offset += length;
  }
  return path || '(no file path)';
}

function parseImageLoadEvent(event) {
  if (event.length < 32) return '(invalid UEFI_IMAGE_LOAD_EVENT)';
  const pathLength = event.readBigUInt64LE(24);
  if (pathLength > BigInt(event.length - 32)) return '(invalid device path length)';
  const length = Number(pathLength);
  return filePathFromDevicePath(event.subarray(32, 32 + length));
}

const EV_EVENT_TAG = 0x00000006;
const EV_EFI_VARIABLE_DRIVER_CONFIG = 0x80000001;
const EV_EFI_ACTION = 0x80000007;
const SIPAEVENT_CONTAINER_MASK = 0x000f0000;
const SIPAEVENT_CONTAINER_CATEGORY = 0x00010000;
const SIPAEVENT_TRUSTBOUNDARY = 0x40010001;
const EFI_GLOBAL_VARIABLE_GUID = Buffer.from(
  '61dfe48bca93d211aa0d00e098032b8c', 'hex');
const DMA_PROTECTION_DISABLED = 'DMA Protection Disabled';
const WBCL_TRUST_BOUNDARY_PCRS = new Set([12, 13, 14, 19, 20]);
const MAX_WBCL_CONTAINER_DEPTH = 16;

const wbclSecurityFields = new Map([
  [0x00040001, ['bootDebugging', 'boolean']],
  [0x00050001, ['osKernelDebug', 'boolean']],
  [0x00050002, ['codeIntegrity', 'boolean']],
  [0x00050003, ['testSigning', 'boolean']],
  [0x00050004, ['dataExecutionPrevention', 'integer']],
  [0x00050005, ['safeMode', 'boolean']],
  [0x00050006, ['winPe', 'boolean']],
  [0x0005000a, ['hypervisorLaunchType', 'integer']],
  [0x0005000c, ['hypervisorIommuPolicy', 'integer']],
  [0x0005000d, ['hypervisorDebug', 'boolean']],
  [0x0005000e, ['driverLoadPolicy', 'integer']],
  [0x00050010, ['hypervisorMmioNxPolicy', 'integer']],
  [0x00050011, ['hypervisorMsrFilterPolicy', 'integer']],
  [0x00050012, ['vsmLaunchType', 'integer']],
  [0x00050021, ['flightSigning', 'boolean']],
  [0x00050030, ['hypervisorBootDmaProtection', 'boolean']],
  [0x000a0001, ['vbsVsmRequired', 'boolean']],
  [0x000a0002, ['vbsSecureBootRequired', 'boolean']],
  [0x000a0003, ['vbsIommuRequired', 'boolean']],
  [0x000a0004, ['vbsMmioNxRequired', 'boolean']],
  [0x000a0005, ['vbsMsrFilteringRequired', 'boolean']],
  [0x000a0006, ['vbsMandatoryEnforcement', 'boolean']],
  [0x000a0007, ['vbsHvciPolicy', 'integer']],
  [0x000a0008, ['vbsMicrosoftBootChainRequired', 'boolean']],
  [0x000a000a, ['vbsVsmNoSecretsEnforced', 'boolean']],
]);

function decodeMeasuredBoolean(data, label) {
  let value;
  if (data.length === 1) value = data[0];
  else if (data.length === 2) value = data.readUInt16LE(0);
  else if (data.length === 4) value = data.readUInt32LE(0);
  else if (data.length === 8) {
    const wide = data.readBigUInt64LE(0);
    if (wide > 1n) throw new Error('invalid measured boolean for ' + label);
    return wide === 1n;
  } else {
    throw new Error('invalid measured boolean width for ' + label);
  }
  if (value !== 0 && value !== 1) {
    throw new Error('invalid measured boolean for ' + label);
  }
  return value === 1;
}

function decodeMeasuredInteger(data, label) {
  let value;
  if (data.length === 1) value = BigInt(data[0]);
  else if (data.length === 2) value = BigInt(data.readUInt16LE(0));
  else if (data.length === 4) value = BigInt(data.readUInt32LE(0));
  else if (data.length === 8) value = data.readBigUInt64LE(0);
  else throw new Error('invalid measured integer width for ' + label);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    return '0x' + value.toString(16);
  }
  return Number(value);
}

function walkWbclTlvs(buffer, start, end, observed, depth = 0) {
  if (depth > MAX_WBCL_CONTAINER_DEPTH) {
    throw new Error('WBCL container nesting is too deep');
  }
  let offset = start;
  while (offset < end) {
    if (offset + 8 > end) throw new Error('truncated WBCL TLV header');
    const type = buffer.readUInt32LE(offset);
    const size = buffer.readUInt32LE(offset + 4);
    offset += 8;
    if (size > end - offset) throw new Error('truncated WBCL TLV value');
    const valueStart = offset;
    const valueEnd = offset + size;
    const data = buffer.subarray(valueStart, valueEnd);
    offset = valueEnd;
    const descriptor = wbclSecurityFields.get(type);
    if (descriptor) {
      const [name, kind] = descriptor;
      const value = kind === 'boolean'
        ? decodeMeasuredBoolean(data, name)
        : decodeMeasuredInteger(data, name);
      (observed[name] ??= []).push(value);
    }
    if ((type & SIPAEVENT_CONTAINER_MASK) === SIPAEVENT_CONTAINER_CATEGORY) {
      walkWbclTlvs(buffer, valueStart, valueEnd, observed, depth + 1);
    }
  }
}

function parseWbclTrustBoundary(event) {
  if (event.length < 8 ||
      event.readUInt32LE(0) !== SIPAEVENT_TRUSTBOUNDARY) {
    return null;
  }
  const payloadSize = event.readUInt32LE(4);
  if (payloadSize !== event.length - 8) {
    throw new Error('malformed WBCL TrustBoundary event size');
  }
  const observed = {};
  walkWbclTlvs(event, 8, event.length, observed);
  return observed;
}

function parseUefiGlobalVariable(event) {
  if (event.length < 16 ||
      !event.subarray(0, 16).equals(EFI_GLOBAL_VARIABLE_GUID)) {
    return null;
  }
  if (event.length < 32) throw new Error('truncated UEFI variable event');
  const nameUnits = event.readBigUInt64LE(16);
  const dataLength = event.readBigUInt64LE(24);
  if (nameUnits > 0x10000n || dataLength > 0x100000n) {
    throw new Error('UEFI variable event is too large');
  }
  const nameBytes = Number(nameUnits) * 2;
  const dataStart = 32 + nameBytes;
  const dataEnd = dataStart + Number(dataLength);
  if (dataEnd > event.length) throw new Error('truncated UEFI variable payload');
  return {
    name: event.subarray(32, dataStart).toString('utf16le').replace(/\0+$/, ''),
    data: event.subarray(dataStart, dataEnd),
  };
}

function evEfiActionText(event) {
  const ascii = event.toString('ascii').replace(/\0+$/, '').trim();
  if (ascii === DMA_PROTECTION_DISABLED) return DMA_PROTECTION_DISABLED;
  const utf16 = event.toString('utf16le').replace(/\0+$/, '').trim();
  if (utf16 === DMA_PROTECTION_DISABLED) return DMA_PROTECTION_DISABLED;
  return null;
}

function verifyMeasuredEventDigest(event, sha256Digest, label) {
  if (!sha256Digest ||
      !crypto.timingSafeEqual(sha256(event), sha256Digest)) {
    throw new Error(label + ' digest does not match measured event data');
  }
}

export function mergeWbclEvidence(...sources) {
  const values = {};
  const dmaProtectionDisabledEvents = [];
  let trustBoundaryEventCount = 0;
  for (const source of sources) {
    if (!source || typeof source !== 'object' || Array.isArray(source)) continue;
    if (Number.isInteger(source.trustBoundaryEventCount) &&
        source.trustBoundaryEventCount >= 0) {
      trustBoundaryEventCount += source.trustBoundaryEventCount;
    }
    if (source.values && typeof source.values === 'object' &&
        !Array.isArray(source.values)) {
      for (const [name, observed] of Object.entries(source.values)) {
        if (!Array.isArray(observed)) continue;
        (values[name] ??= []).push(...observed);
      }
    }
    if (Array.isArray(source.dmaProtectionDisabledEvents)) {
      dmaProtectionDisabledEvents.push(
        ...source.dmaProtectionDisabledEvents.map((entry) => ({ ...entry })));
    }
  }
  return {
    trustBoundaryEventCount,
    values,
    dmaProtectionDisabledEvents,
  };
}

export function replayEventLog(log, pcrValues, requiredEventPcrs) {
  const reader = new LeReader(log);
  if (reader.u32() !== 0 || reader.u32() !== 0x00000003 || reader.take(20).length !== 20) {
    throw new Error('first TCG event must be PCR 0 EV_NO_ACTION');
  }
  const spec = parseSpecId(reader.take(reader.u32()));
  const replayed = Array.from({ length: 24 }, () => Buffer.alloc(32));
  const touched = new Set();
  const bootImages = [];
  const eventsByPcr = {};
  const eventsByType = {};
  const wbclValues = Object.fromEntries(
    [...wbclSecurityFields.values()].map(([name]) => [name, []]));
  const secureBootValues = [];
  const dmaProtectionDisabledEvents = [];
  let trustBoundaryEventCount = 0;
  let eventCount = 1;

  while (!reader.done()) {
    const pcr = reader.u32();
    const type = reader.u32();
    if (pcr >= 24) throw new Error('TCG event refers to PCR outside 0 through 23');
    const digestCount = reader.u32();
    if (digestCount > 32) throw new Error('invalid TCG digest count');
    let sha256Digest = null;
    for (let index = 0; index < digestCount; index++) {
      const algorithm = reader.u16();
      const size = spec.digestSizes.get(algorithm);
      if (!size) throw new Error('unknown TCG digest algorithm');
      const digest = reader.take(size);
      if (algorithm === 0x000b) sha256Digest = digest;
    }
    const event = reader.take(reader.u32());
    if (type !== 0x00000003) {
      if (!sha256Digest) throw new Error('measured TCG event lacks SHA-256 digest');
      replayed[pcr] = sha256(Buffer.concat([replayed[pcr], sha256Digest]));
      touched.add(pcr);
    }

    const typeKey = '0x' + type.toString(16).padStart(8, '0');
    eventsByPcr[String(pcr)] = (eventsByPcr[String(pcr)] ?? 0) + 1;
    eventsByType[typeKey] = (eventsByType[typeKey] ?? 0) + 1;
    if (sha256Digest && (type === 0x80000003 || type === 0x80000004 || type === 0x80000005)) {
      bootImages.push({
        pcr,
        type: typeKey,
        kind: type === 0x80000003 ? 'application' :
          type === 0x80000004 ? 'bootDriver' : 'runtimeDriver',
        path: parseImageLoadEvent(event),
        sha256: sha256Digest.toString('hex'),
      });
    }
    if (type === EV_EVENT_TAG &&
        WBCL_TRUST_BOUNDARY_PCRS.has(pcr)) {
      const observed = parseWbclTrustBoundary(event);
      if (observed) {
        verifyMeasuredEventDigest(
          event, sha256Digest, 'WBCL TrustBoundary event');
        trustBoundaryEventCount++;
        for (const [name, values] of Object.entries(observed)) {
          wbclValues[name].push(...values);
        }
      }
    }
    if (pcr === 7 && type === EV_EFI_VARIABLE_DRIVER_CONFIG) {
      const variable = parseUefiGlobalVariable(event);
      if (variable?.name === 'SecureBoot') {
        if (variable.data.length === 0) {
          throw new Error('SecureBoot UEFI variable has no data');
        }
        verifyMeasuredEventDigest(
          event, sha256Digest, 'SecureBoot UEFI variable event');
        secureBootValues.push(decodeMeasuredBoolean(
          variable.data, 'SecureBoot UEFI variable'));
      }
    }
    if (pcr === 7 && type === EV_EFI_ACTION) {
      const text = evEfiActionText(event);
      if (text) {
        verifyMeasuredEventDigest(
          event, sha256Digest, 'DMA Protection Disabled event');
        dmaProtectionDisabledEvents.push({
          pcr,
          text,
          digestSha256: sha256Digest?.toString('hex') ?? null,
        });
      }
    }
    eventCount++;
  }

  if (touched.size === 0) throw new Error('TCG log contains no measured events');
  for (const pcr of requiredEventPcrs) {
    if (!Number.isInteger(pcr) || pcr < 0 || pcr >= 24 || !touched.has(pcr)) {
      throw new Error('TCG event log does not measure required PCR ' + pcr);
    }
  }
  for (const pcr of touched) {
    const quoted = Buffer.from(pcrValues[String(pcr)], 'hex');
    if (!crypto.timingSafeEqual(replayed[pcr], quoted)) {
      throw new Error('TCG event log does not reproduce PCR ' + pcr);
    }
  }
  return {
    spec: {
      platformClass: spec.platformClass,
      specVersionMajor: spec.specVersionMajor,
      specVersionMinor: spec.specVersionMinor,
      specErrata: spec.specErrata,
      uintnSize: spec.uintnSize,
      algorithms: spec.algorithms,
    },
    eventCount,
    eventsByPcr,
    eventsByType,
    replayCheckedPcrs: [...touched].sort((left, right) => left - right),
    bootImages,
    secureBoot: {
      observed: secureBootValues,
      enabled: secureBootValues.length === 0
        ? null
        : secureBootValues.every(Boolean),
    },
    wbcl: {
      trustBoundaryEventCount,
      values: wbclValues,
      dmaProtectionDisabledEvents,
    },
    sha256: sha256Hex(log),
  };
}
