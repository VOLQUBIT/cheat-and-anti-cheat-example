// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import net from 'node:net';

function checksum(payload) {
  let sum = 0;
  for (const byte of Buffer.from(payload, 'latin1')) {
    sum = (sum + byte) & 0xff;
  }
  return sum.toString(16).padStart(2, '0');
}

function packet(payload) {
  return '$' + payload + '#' + checksum(payload);
}

function hexValue(text) {
  return BigInt(text).toString(16);
}

class GdbClient {
  constructor(port) {
    this.port = port;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.queue = [];
    this.waiters = [];
  }

  async connect() {
    this.socket = net.createConnection({
      host: '127.0.0.1',
      port: this.port,
    });
    this.socket.on('data', (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this._parse();
    });
    await new Promise((resolve, reject) => {
      this.socket.once('connect', resolve);
      this.socket.once('error', reject);
    });
    await new Promise((resolve) => setTimeout(resolve, 150));
  }

  _parse() {
    for (;;) {
      const start = this.buffer.indexOf(0x24);
      if (start < 0) {
        this.buffer = Buffer.alloc(0);
        return;
      }
      if (start > 0) this.buffer = this.buffer.subarray(start);
      const end = this.buffer.indexOf(0x23, 1);
      if (end < 0 || this.buffer.length < end + 3) return;
      const payload = this.buffer.subarray(1, end).toString('latin1');
      const expected = this.buffer
        .subarray(end + 1, end + 3).toString('ascii').toLowerCase();
      this.buffer = this.buffer.subarray(end + 3);
      if (checksum(payload) !== expected) continue;
      if (this.socket) this.socket.write('+');
      const waiter = this.waiters.shift();
      if (waiter) waiter.resolve(payload);
      else this.queue.push(payload);
    }
  }

  _next(timeoutMs = 5000) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject,
      };
      const timer = setTimeout(() => {
        const index = this.waiters.indexOf(waiter);
        if (index >= 0) this.waiters.splice(index, 1);
        reject(new Error('GDB RSP timeout'));
      }, timeoutMs);
      this.waiters.push(waiter);
    });
  }

  send(payload) {
    this.socket.write(Buffer.from(packet(payload), 'latin1'));
  }

  sendRaw(data) {
    this.socket.write(data);
  }

  async qSupported() {
    this.send('qSupported:multiprocess+');
    for (;;) {
      const reply = await this._next();
      if (reply === '' || reply.includes('vContSupported')) return reply;
    }
  }

  async rcmd(command) {
    this.send(
      'qRcmd,' + Buffer.from(command + ' ', 'utf8').toString('hex'));
    let output = '';
    for (;;) {
      const reply = await this._next(10000);
      if (reply === 'OK') return output;
      if (reply.startsWith('O')) {
        output += Buffer.from(reply.slice(1), 'hex').toString('latin1');
      } else if (reply.startsWith('E')) {
        throw new Error('GDB RSP command failed: ' + reply);
      }
    }
  }

  continueVm() {
    this.send('vCont;c');
  }

  close() {
    if (this.socket) this.socket.destroy();
    this.socket = null;
  }
}

async function main() {
  const [portText = '2159', ...args] = process.argv.slice(2);
  if (args.length === 0) {
    console.error(
      'usage: node vbox-gdb.mjs <port> <debugger-command | continue | stop>');
    process.exit(2);
  }
  const client = new GdbClient(Number(portText));
  await client.connect();
  try {
    await client.qSupported();
    if (args[0] === 'continue') {
      client.continueVm();
      await new Promise((resolve) => setTimeout(resolve, 250));
      console.log('continued');
      return;
    }
    if (args[0] === 'stop') {
      process.stdout.write(await client.rcmd('stop'));
      return;
    }
    if (args[0] === 'read-phys') {
      const address = hexValue(args[1]);
      const length = hexValue(args[2] || '0x1c');
      const output = await client.rcmd(
        'db %%0x' + address + ' L' + length);
      process.stdout.write(output);
      client.continueVm();
      await new Promise((resolve) => setTimeout(resolve, 250));
      return;
    }
    if (args[0] === 'write-phys') {
      const address = hexValue(args[1]);
      const value = hexValue(args[2] || '9999');
      const writeOutput = await client.rcmd(
        'ed %%0x' + address + ' 0x' + value);
      const readOutput = await client.rcmd(
        'db %%0x' + address + ' L4');
      process.stdout.write(writeOutput);
      process.stdout.write(readOutput);
      client.continueVm();
      await new Promise((resolve) => setTimeout(resolve, 250));
      return;
    }
    process.stdout.write(await client.rcmd(args.join(' ')));
    client.continueVm();
    await new Promise((resolve) => setTimeout(resolve, 250));
  } finally {
    client.close();
  }
}

main().catch((error) => {
  console.error(error.stack || error.message);
  process.exit(1);
});
