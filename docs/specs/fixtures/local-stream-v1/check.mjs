// Reads vectors.json with its own small CBOR reader, written from the profile.
// Run from any folder: node docs/specs/fixtures/local-stream-v1/check.mjs
// It starts no client, opens nothing encrypted and proves no interoperability.
// Node's Ed25519 check is not the strict one that a client must use.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

// SHA-256 of the approved vectors.json, parsed and written again by JSON.stringify,
// so line endings and spacing do not matter. Change it only with a reviewed change of the examples.
const APPROVED = 'b9192ae8e2833ebabd9356a42efdf2600cbe94f45bef9b112d9fe1e288c059a0';
const LIMITS = { request: 32_768, welcome: 65_536, message: 4_096 };
const LARGEST_PAYLOAD = 61_440;
const KINDS = ['', 'ready', 'text', 'close'];
const FORBIDDEN = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u;
const ONLY_SPACES = /^[ \u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]*$/u;
const ascii = (text) => Buffer.from(text, 'latin1');
const hex = (text) => {
  assert.match(text, /^(?:[0-9a-f]{2})*$/);
  return Buffer.from(text, 'hex');
};

function head(major, value) {
  const n = BigInt(value);
  if (n < 24n) return Buffer.from([(major << 5) | Number(n)]);
  const width = n < 0x100n ? 1 : n < 0x1_0000n ? 2 : n < 0x1_0000_0000n ? 4 : 8;
  const bytes = Buffer.from(n.toString(16).padStart(width * 2, '0'), 'hex');
  return Buffer.concat([Buffer.from([(major << 5) | (24 + Math.log2(width))]), bytes]);
}

// Integers become BigInt, byte strings Buffer and arrays Array.
// Every head must be the shortest one, so each value has one encoding.
function item(bytes, at = 0, depth = 0) {
  assert(at < bytes.length && depth < 3, 'missing item');
  const major = bytes[at] >> 5;
  const info = bytes[at] & 31;
  assert([0, 2, 4].includes(major) && info < 28, 'type or indefinite length');
  const width = info < 24 ? 0 : 2 ** (info - 24);
  let next = at + 1 + width;
  assert(next <= bytes.length, 'short head');
  const value = width ? BigInt(`0x${bytes.subarray(at + 1, next).toString('hex')}`) : BigInt(info);
  assert(head(major, value).equals(bytes.subarray(at, next)), 'not the shortest head');
  if (major === 0) return [value, next];
  if (major === 2) {
    assert(value <= BigInt(bytes.length - next), 'short byte string');
    const end = next + Number(value);
    return [bytes.subarray(next, end), end];
  }
  assert(value <= 32n, 'too many items');
  const list = [];
  for (let i = 0n; i < value; i += 1n) {
    const [entry, after] = item(bytes, next, depth + 1);
    list.push(entry);
    next = after;
  }
  return [list, next];
}

function object(bytes, count) {
  const [list, end] = item(bytes);
  assert(Array.isArray(list) && list.length === count, 'item count');
  assert.equal(end, bytes.length, 'bytes left over');
  return list;
}

function frameLength(prefix, kind) {
  assert(prefix.length === 4, 'short length');
  const length = prefix.readUInt32BE();
  assert(length >= 1 && length <= LIMITS[kind], 'frame length');
  return length;
}

function envelope(bytes, kind, end) {
  assert(bytes.length >= 1 && bytes.length <= LIMITS[kind], 'object size');
  const [version, type, id, expiry, payload] = object(bytes, 5);
  assert(version === 1n && type === 1n, 'version or type');
  assert(Buffer.isBuffer(id) && id.length === 16 && id.some(Boolean), 'envelope ID');
  assert.equal(expiry, BigInt(end), 'expiry');
  assert(Buffer.isBuffer(payload) && payload.length <= LARGEST_PAYLOAD, 'payload');
  return payload;
}

function checkMessage(sequence, kind, text) {
  if (kind === 'text') {
    assert(sequence <= 1_022, 'text number');
    assert(Buffer.byteLength(text) <= 1_024 && !FORBIDDEN.test(text) && !ONLY_SPACES.test(text), 'text');
  } else {
    assert(kind === 'ready' ? sequence === 0 : kind === 'close' && sequence <= 1_023, 'number');
  }
}

function encodeBody(sequence, kind, text = '') {
  checkMessage(sequence, kind, text);
  const content = Buffer.from(text);
  const heads = [head(0, sequence), head(0, KINDS.indexOf(kind)), head(2, content.length)];
  return Buffer.concat([hex('8701060202'), ...heads, content]);
}

function decodeBody(bytes, expected) {
  const [version, type, application, transport, sequence, code, content] = object(bytes, 7);
  assert.deepEqual([version, type, application, transport], [1n, 6n, 2n, 2n]);
  assert.equal(sequence, BigInt(expected), 'number');
  assert(typeof code === 'bigint' && code >= 1n && code <= 3n && Buffer.isBuffer(content));
  const kind = KINDS[Number(code)];
  assert(kind === 'text' || content.length === 0, 'content');
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(content);
  checkMessage(expected, kind, text);
  return { kind, text };
}

// One client after joining. Times are seconds after I, already guarded.
class Side {
  constructor(name, readyEnd) {
    Object.assign(this, { name, readyEnd, sent: 0, received: 0, ready: false, own: false, peer: false, closeEnd: Infinity });
  }

  before(at, end) {
    assert(at < Math.min(end, this.closeEnd, 1_800), 'ended');
  }

  send(at, kind, text) {
    this.before(at, Infinity);
    assert(!this.own && (kind === 'close' || !this.peer), 'after a close');
    assert(this.ready ? kind !== 'ready' : kind === 'ready' && this.name === 'guest', 'ready');
    const body = encodeBody(this.sent, kind, text);
    this.sent += 1;
    this.ready = true;
    if (kind === 'close') Object.assign(this, { own: true, closeEnd: at + 5 });
    return body;
  }

  receive(at, bytes) {
    const opens = !this.ready;
    this.before(at, opens ? this.readyEnd : Infinity);
    const { kind } = decodeBody(bytes, this.received);
    assert(!this.peer, 'after the peer closed');
    assert.equal(kind === 'ready', opens && this.name === 'host', 'ready');
    this.received += 1;
    this.ready = true;
    this.peer = kind === 'close';
  }

  end(at) {
    this.before(at, Infinity);
    assert(this.own && this.peer, 'ended without both closes');
  }
}

function converse({ ready_end: readyEnd, steps }) {
  const sides = { host: new Side('host', readyEnd), guest: new Side('guest', readyEnd) };
  const ended = new Set();
  for (const step of steps) {
    const side = sides[step.side];
    const act = () => {
      if (step.act === 'send') assert.deepEqual(side.send(step.at, step.kind, step.text), hex(step.hex));
      else if (step.act === 'receive') side.receive(step.at, hex(step.hex));
      else side.end(step.at);
    };
    if (step.refused) assert.throws(act, assert.AssertionError);
    else act();
    if (step.act === 'end' && !step.refused) ended.add(step.side);
  }
  return ended.size === 2;
}

function clock(readings) {
  let [anchorUnix, anchorElapsed, last, now] = [0, 0, 0, null];
  for (const [elapsed, unix] of readings) {
    if (elapsed < last) return null;
    last = elapsed;
    const least = anchorUnix + Math.ceil((elapsed - anchorElapsed) / 1_000);
    if (unix + 2 < least) return null;
    if (unix > least) [anchorUnix, anchorElapsed] = [unix, elapsed];
    now = Math.max(unix, least);
  }
  return now;
}

function signedBy(publicKey, bytes, signature) {
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: publicKey.toString('base64url') };
  assert(verify(null, bytes, createPublicKey({ key: jwk, format: 'jwk' }), signature), 'signature');
}

// RFC 9420 section 2.1.2 length, for the sizes used here.
function vector(...parts) {
  const bytes = Buffer.concat(parts);
  const length = bytes.length < 64 ? [bytes.length] : [0x40 | (bytes.length >> 8), bytes.length & 255];
  return Buffer.concat([Buffer.from(length), bytes]);
}

// The one layout this profile allows, RFC 9420 sections 7.2 and 10.
function keyPackage(message, expected) {
  const key = '20([0-9a-f]{64})';
  const signature = '4040([0-9a-f]{128})';
  const capabilities = '020001' + '020001' + '00' + '00' + '020001';
  const leaf = `${key}${key}0001${key}${capabilities}01([0-9a-f]{16})([0-9a-f]{16})00${signature}`;
  const found = message.toString('hex').match(new RegExp(`^0001000500010001${key}${leaf}00${signature}$`));
  assert(found, 'layout');
  const [, , , signer, identity, from, to, leafSignature, packageSignature] = found;
  assert.deepEqual([signer, identity], [expected.leaf_signature_key, expected.identity]);
  assert.deepEqual([BigInt(`0x${from}`), BigInt(`0x${to}`)], [BigInt(expected.not_before), BigInt(expected.not_after)]);
  const input = Buffer.concat([vector(ascii('MLS 1.0 KeyPackage Reference')), vector(message.subarray(4))]);
  assert(input.equals(hex(expected.reference_input)), 'reference input');
  assert.equal(createHash('sha256').update(input).digest('hex'), expected.reference);
  const label = (name, bytes) => Buffer.concat([vector(ascii(`MLS 1.0 ${name}`)), vector(bytes)]);
  // Positions: 4 + 4 + 33 bytes, the leaf, one byte for no extensions, the signature.
  signedBy(hex(signer), label('LeafNodeTBS', message.subarray(41, -133)), hex(leafSignature));
  signedBy(hex(signer), label('KeyPackageTBS', message.subarray(4, -66)), hex(packageSignature));
}

// A failed assertion carries the bytes it compared. Name the place only.
let current = 'reading vectors.json';
process.on('uncaughtException', () => {
  console.error(`local stream v1: failed at ${current}`);
  process.exit(1);
});

const data = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
current = 'approved fingerprint';
assert(createHash('sha256').update(JSON.stringify(data)).digest('hex') === APPROVED);
const whole = (entry) => Buffer.concat([hex(entry.hex), Buffer.alloc(entry.fill ?? 0, hex(data.fill_byte))]);
let checked = 0;
function each(name, check) {
  assert(data[name].length > 0);
  for (const [index, entry] of data[name].entries()) {
    current = `${name}, ${entry.name ?? `entry ${index}`}`;
    check(entry);
    checked += 1;
  }
}

current = 'times';
assert.equal(data.format, 1);
assert.equal(data.invitation_end, data.issued + 600);
assert.equal(data.request_end, data.issued + 120);
assert.equal(data.session_end, data.issued + 1_800);

const objects = {};
each('objects', ({ name, items, hex: bytes }) => { objects[name] = object(hex(bytes), items); });
current = 'join objects and derived values';
const raw = Object.fromEntries(data.objects.map((entry) => [entry.name, hex(entry.hex)]));
const { invitation, endpoint, 'inner-request': inner, 'outer-request': outer } = objects;
const [id, issued, expires] = invitation.slice(7, 10);
const [challenge, , inviter, keyId, recipient, signature] = invitation.slice(12);
assert(raw.invitation.subarray(0, 9).equals(hex('920202010101020250')));
assert.deepEqual([issued, expires], [BigInt(data.issued), BigInt(data.invitation_end)]);
assert.deepEqual(inner.slice(3, 7), [id, challenge, keyId, inviter]);
assert.deepEqual(inner.slice(18), [2n, 2n, endpoint]);
assert(endpoint[2] === 2n && endpoint[6] === inner[9] && inner[9] === BigInt(data.request_end));
assert.deepEqual(outer.slice(3, 5), [id, keyId]);
assert(raw['outer-request-aad'].equals(Buffer.concat([hex('86'), raw['outer-request'].subarray(1, 72)])));

const { derived } = data;
const signed = Buffer.concat([ascii('session-chat/signed-invitation/v2\0'), hex('91'), raw.invitation.subarray(1, -66)]);
assert(signed.equals(hex(derived['signature-input'])));
signedBy(inviter, signed, signature);
assert(Buffer.concat([ascii('session-chat/invitation-capability-psk/v1\0'), id, challenge, keyId]).equals(hex(derived['psk-id'])));
const fixed = [ascii('session-chat/join-request-hpke/v1\0'), hex('00020001000100020002')];
assert(Buffer.concat([...fixed, id, challenge, keyId, recipient, inviter]).equals(hex(derived['hpke-info'])));
checked += 3;

current = 'key_package';
assert.deepEqual([data.key_package.not_before, data.key_package.not_after], [data.issued - 5, data.issued + 3_595]);
keyPackage(hex(data.key_package.hex), data.key_package);
checked += 1;

each('frame_lengths', ({ frame, hex: prefix, length, accept }) => {
  if (accept) assert.equal(frameLength(hex(prefix), frame), length);
  else assert.throws(() => frameLength(hex(prefix), frame), assert.AssertionError);
});
each('frames', ({ hex: bytes, object: payload, accept }) => {
  const read = () => {
    const input = hex(bytes);
    assert.equal(frameLength(input.subarray(0, 4), 'message'), input.length - 4);
    return input.subarray(4);
  };
  if (accept) assert(read().equals(hex(payload)));
  else assert.throws(read, assert.AssertionError);
});
each('envelopes', (entry) => {
  const payload = envelope(whole(entry), entry.frame, entry.end);
  assert.equal(payload.length, entry.fill ?? 1);
});
each('refused_envelopes', (entry) => {
  assert.throws(() => envelope(whole(entry), entry.frame, entry.end), assert.AssertionError);
});
each('bodies', ({ sequence, kind, text = '', hex: bytes }) => {
  assert(encodeBody(sequence, kind, text).equals(hex(bytes)));
  assert.deepEqual(decodeBody(hex(bytes), sequence), { kind, text });
});
const REFUSALS = ['ERR_ASSERTION', 'ERR_ENCODING_INVALID_ENCODED_DATA'];
each('refused_bodies', ({ sequence, hex: bytes }) => {
  assert.throws(() => decodeBody(hex(bytes), sequence), (error) => REFUSALS.includes(error.code));
});
each('conversations', (entry) => assert(entry.result === 'closed' && converse(entry)));
each('refused_conversations', (entry) => {
  assert(entry.result === 'refused' && entry.steps.at(-1).refused && !converse(entry));
});
each('clocks', ({ readings, now }) => assert.equal(clock(readings), now));
each('waits', ({ start_unix: start, length, caps, end }) => {
  assert.equal(Math.min(start + length, ...Object.values(caps)), end);
});
each('requests', ({ guest_unix: unix, issued: start, end }) => {
  assert.deepEqual([Math.max(unix, 0), Math.min(start + 120, 600)], [start, end]);
});
console.log(`local stream v1: ${checked} synthetic examples agree`);
