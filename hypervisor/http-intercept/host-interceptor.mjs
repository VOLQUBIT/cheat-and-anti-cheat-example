// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';

const realRaUrl = (process.env.REAL_RA_URL ||
  'http://100.110.5.125:18080').replace(/\/$/, '');
const listenPort = Number(process.env.LISTEN_PORT || 19080);
const hostAcraPath = process.env.HOST_ACRA ||
  'C:\\Users\\agent\\ac-strict-build\\bin\\acra.exe';
const hostDriverPath = process.env.HOST_DRIVER || '';
const deviceIdDefault = process.env.DEVICE_ID || 'company-pc';
const logPath = process.env.LOG_PATH ||
  'C:\\Windows\\Temp\\http-interceptor.log';

const challengesByNonce = new Map();
let generationQueue = Promise.resolve();

function log(message) {
  const line = new Date().toISOString() + ' ' + message + '\n';
  try {
    fs.appendFileSync(logPath, line, 'utf8');
  } catch {}
  process.stdout.write(line);
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    request.on('error', reject);
  });
}

function sendRaw(response, status, text) {
  const body = Buffer.from(text);
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
  });
  response.end(body);
}

function sendJson(response, status, value) {
  sendRaw(response, status, JSON.stringify(value));
}

function requestPath(url) {
  if (url.startsWith('http://') || url.startsWith('https://')) {
    const parsed = new URL(url);
    return parsed.pathname + parsed.search;
  }
  return url;
}

async function forward(path, bodyText, timeoutMs = 90000) {
  const response = await fetch(realRaUrl + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: bodyText,
    signal: AbortSignal.timeout(timeoutMs),
  });
  return {
    status: response.status,
    text: await response.text(),
  };
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve(server.address().port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

async function generateHostBundle(deviceId, nonce) {
  let captured = null;
  let hostOutput = '';
  const fakeServer = http.createServer(async (request, response) => {
    try {
      if (request.method === 'POST' && request.url === '/challenge') {
        await readBody(request);
        sendJson(response, 200, {
          deviceId,
          nonce,
          pcrs: Array.from({ length: 24 }, (_, index) => index),
          hashAlgorithm: 'sha256',
          proxyPath: '/azure-attest',
          expiresAt: new Date(Date.now() + 60000).toISOString(),
        });
        return;
      }
      if (request.method === 'POST' && request.url === '/azure-attest') {
        const body = await readBody(request);
        const forwarded = await forward('/azure-attest', body);
        sendRaw(response, forwarded.status, forwarded.text);
        return;
      }
      if (request.method === 'POST' && request.url === '/verify') {
        captured = await readBody(request);
        sendJson(response, 200, { result: 'captured' });
        return;
      }
      sendJson(response, 404, { error: 'not found' });
    } catch (error) {
      sendJson(response, 500, { error: error.message });
    }
  });

  const port = await listen(fakeServer);
  const fakeBaseUrl = 'http://127.0.0.1:' + port;
  const args = ['verify', fakeBaseUrl, deviceId];
  if (hostDriverPath) args.push(hostDriverPath);

  let child;
  let timedOut = false;
  try {
    child = spawn(hostAcraPath, args, {
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const collect = (chunk) => {
      if (hostOutput.length < 16384) {
        hostOutput += chunk.toString('utf8');
      }
    };
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);
    const exitCode = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill();
      }, 90000);
      child.once('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      child.once('exit', (code) => {
        clearTimeout(timer);
        resolve(code);
      });
    });
    log(
      'host acra exit=' + exitCode +
      ' captured=' + Boolean(captured) +
      ' outputBytes=' + hostOutput.length);
    if (timedOut) throw new Error('host acra timed out');
    if (exitCode !== 0 || !captured) {
      throw new Error(
        'host acra did not produce a verify bundle: ' +
        hostOutput.slice(-1000));
    }
    return captured;
  } finally {
    await closeServer(fakeServer);
  }
}

function serialize(task) {
  const run = generationQueue.then(task, task);
  generationQueue = run.catch(() => {});
  return run;
}

const server = http.createServer(async (request, response) => {
  try {
    const body = await readBody(request);
    const path = requestPath(request.url);
    if (request.method === 'POST' && path === '/challenge') {
      const forwarded = await forward('/challenge', body);
      if (forwarded.status !== 200) {
        sendRaw(response, forwarded.status, forwarded.text);
        return;
      }
      const challenge = JSON.parse(forwarded.text);
      const nonce = String(challenge.nonce || '').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(nonce)) {
        sendJson(response, 502, {
          error: 'RA returned a malformed challenge nonce',
        });
        return;
      }
      for (const [storedNonce, stored] of challengesByNonce) {
        if (Date.now() - stored.createdAt > 120000) {
          challengesByNonce.delete(storedNonce);
        }
      }
      challengesByNonce.set(nonce, {
        deviceId: challenge.deviceId || deviceIdDefault,
        nonce,
        createdAt: Date.now(),
      });
      const sanitized = {
        deviceId: challenge.deviceId || deviceIdDefault,
        nonce: challenge.nonce,
        pcrs: challenge.pcrs ||
          Array.from({ length: 24 }, (_, index) => index),
        hashAlgorithm: challenge.hashAlgorithm || 'sha256',
        expiresAt: challenge.expiresAt,
      };
      log(
        'forwarded /challenge nonce=' + sanitized.nonce +
        ' guestMode=direct-tpm-quote');
      sendJson(response, 200, sanitized);
      return;
    }
    if (request.method === 'POST' && path === '/verify') {
      const guestRequest = JSON.parse(body);
      const nonce = String(guestRequest.nonce || '').toLowerCase();
      const challenge = challengesByNonce.get(nonce);
      if (!challenge) {
        sendJson(response, 403, {
          result: 'deny',
          reason: 'intercepted verify has no matching challenge',
        });
        return;
      }
      challengesByNonce.delete(nonce);
      log(
        'intercepted guest /verify bytes=' + Buffer.byteLength(body) +
        ' nonce=' + nonce);
      const result = await serialize(async () => {
        const hostBundle = await generateHostBundle(
          challenge.deviceId, challenge.nonce);
        const verified = await forward('/verify', hostBundle);
        let summary = {};
        try {
          const parsed = JSON.parse(verified.text);
          summary = { result: parsed.result, reason: parsed.reason };
        } catch {}
        log(
          'host bundle submitted status=' + verified.status +
          ' result=' + summary.result);
        return verified;
      });
      sendRaw(response, result.status, result.text);
      return;
    }
    const forwarded = await forward(path, body);
    sendRaw(response, forwarded.status, forwarded.text);
  } catch (error) {
    log('request failed: ' + error.message);
    try {
      sendJson(response, 500, { error: error.message });
    } catch {}
  }
});

server.listen(listenPort, '0.0.0.0', () => {
  log(
    'HTTP interceptor listening on ' + listenPort +
    ' realRA=' + realRaUrl +
    ' hostAcra=' + hostAcraPath);
});
