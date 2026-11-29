"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { createCipheriv, createDecipheriv, randomBytes } = require("node:crypto");
const { sealSecrets, openSecrets, ShieldSecretsError, MAX_SECRETS_PLAINTEXT_BYTES } = require("./secrets.cjs");

const context = { app: "nav-gjengen", environment: "production", purpose: "server-config" };
const kid = "key-2026-11";
const key = Buffer.from(Array.from({ length: 32 }, (_, index) => index));
const keys = { [kid]: key };
const plaintext = '{"example":"norsk æøå"}';
const aad = Buffer.from('["vedoy/shield/server-secrets",1,"A256GCM","key-2026-11","nav-gjengen","production","server-config"]', "utf8");

function seal(value = plaintext) { return sealSecrets(value, { key, kid, context }); }
function open(packet, options = { keys, context }) { return openSecrets(packet, options); }
function flip(value) { const bytes = Buffer.from(value, "base64url"); bytes[0] ^= 1; return bytes.toString("base64url"); }
function rejected(fn) {
  assert.throws(fn, (error) => error instanceof ShieldSecretsError && error.code === "SHIELD_SECRETS_ERROR" && error.message === "Shield could not process the secrets envelope.");
}

test("decrypts a fixed independently produced Python cryptography AESGCM fixture", () => {
  // Public test fixture: key=00..1f, iv=00..0b. Produced by Python cryptography's
  // AESGCM.encrypt(iv, plaintext.encode('utf-8'), aad), splitting its final16B.
  // The production sealing API has no deterministic-nonce option.
  const fixture = {
    v: 1, alg: "A256GCM", kid,
    iv: "AAECAwQFBgcICQoL",
    tag: "IkeJR06kGnfHN6Jcr9y6IA",
    ciphertext: "PCCzY6SIsnfoY62p34YKHuj2RJIzw5zZGho",
  };
  assert.equal(open(fixture), plaintext);
});

test("new envelopes interoperate with standard AES-256-GCM and do not change supplied keys", () => {
  const before = Buffer.from(key);
  const packet = seal();
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(packet.iv, "base64url"), { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(packet.tag, "base64url"));
  assert.equal(Buffer.concat([decipher.update(Buffer.from(packet.ciphertext, "base64url")), decipher.final()]).toString("utf8"), plaintext);
  assert.equal(open(packet), plaintext);
  assert.deepEqual(key, before);
  assert.ok(Object.isFrozen(packet));
  assert.deepEqual(Object.keys(packet), ["v", "alg", "kid", "iv", "tag", "ciphertext"]);
});

test("every seal uses a fresh 12-byte nonce and caller-supplied nonces are forbidden", () => {
  const nonces = new Set();
  for (let i = 0; i < 32; i += 1) {
    const packet = seal();
    assert.equal(Buffer.from(packet.iv, "base64url").length, 12);
    assert.equal(Buffer.from(packet.tag, "base64url").length, 16);
    assert.equal(open(packet), plaintext);
    nonces.add(packet.iv);
  }
  assert.equal(nonces.size, 32);
  rejected(() => sealSecrets(plaintext, { key, kid, context, iv: Buffer.alloc(12) }));
});

test("tampering any envelope field fails authentication or strict validation", () => {
  const packet = seal();
  for (const mutation of [
    { v: 2 }, { alg: "A128GCM" }, { kid: "other-key" },
    { iv: flip(packet.iv) }, { tag: flip(packet.tag) }, { ciphertext: flip(packet.ciphertext) },
  ]) rejected(() => open({ ...packet, ...mutation }, { keys: { ...keys, "other-key": key }, context }));
  for (const field of Object.keys(packet)) {
    const removed = { ...packet }; delete removed[field];
    rejected(() => open(removed));
  }
  rejected(() => open({ ...packet, extra: "ignored?" }));
});

test("caller context, unknown keys and wrong keys cannot decrypt an envelope", () => {
  const packet = seal();
  for (const field of ["app", "environment", "purpose"]) rejected(() => open(packet, { keys, context: { ...context, [field]: "different" } }));
  rejected(() => open(packet, { keys: { different: key }, context }));
  rejected(() => open(packet, { keys: { [kid]: randomBytes(32) }, context }));
  // Property order never changes the context contract.
  assert.equal(open(packet, { keys, context: { purpose: context.purpose, app: context.app, environment: context.environment } }), plaintext);
});

test("base64url is canonical and strictly bounded, with exactly sized IV and tag", () => {
  const packet = seal();
  for (const field of ["iv", "tag", "ciphertext"]) {
    for (const value of [`${packet[field]}=`, ` ${packet[field]}`, `${packet[field]}\n`, "+/", "A"]) rejected(() => open({ ...packet, [field]: value }));
  }
  rejected(() => open({ ...packet, iv: Buffer.alloc(11).toString("base64url") }));
  rejected(() => open({ ...packet, iv: Buffer.alloc(13).toString("base64url") }));
  rejected(() => open({ ...packet, tag: Buffer.alloc(15).toString("base64url") }));
  rejected(() => open({ ...packet, tag: Buffer.alloc(17).toString("base64url") }));
  rejected(() => open({ ...packet, ciphertext: Buffer.alloc(MAX_SECRETS_PLAINTEXT_BYTES + 1).toString("base64url") }));
  // Alternate unused pad bits decode to the same bytes in permissive decoders.
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = alphabet.indexOf(packet.tag.at(-1));
  const nonCanonical = packet.tag.slice(0, -1) + alphabet[last | 1];
  assert.deepEqual(Buffer.from(nonCanonical, "base64url"), Buffer.from(packet.tag, "base64url"));
  rejected(() => open({ ...packet, tag: nonCanonical }));
});

test("UTF-8 byte bounds, empty text and Unicode are handled without silent replacement", () => {
  assert.equal(open(seal("")), "");
  assert.equal(open(seal("\ufeffHei æøå 🛡️")), "\ufeffHei æøå 🛡️");
  const maximum = "ø".repeat(MAX_SECRETS_PLAINTEXT_BYTES / 2);
  assert.equal(open(seal(maximum)), maximum);
  rejected(() => seal(maximum + "x"));
  rejected(() => seal("\ud800"));
  rejected(() => sealSecrets(Buffer.from("text"), { key, kid, context }));
  // Even authenticated arbitrary binary input is not accepted as UTF-8 text.
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 }); cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(Buffer.from([0xff])), cipher.final()]);
  rejected(() => open({ v: 1, alg: "A256GCM", kid, iv: iv.toString("base64url"), tag: cipher.getAuthTag().toString("base64url"), ciphertext: ciphertext.toString("base64url") }));
});

test("unsafe records, getters, symbols, invalid context and invalid key lengths are rejected", () => {
  const packet = seal();
  rejected(() => open(Object.assign(Object.create({ inherited: true }), packet)));
  rejected(() => open({ ...packet, [Symbol("hidden")]: true }));
  rejected(() => open(Object.defineProperty({ ...packet }, "secret", { value: "hidden", enumerable: false })));
  let getterCalled = false;
  const withGetter = { ...packet };
  Object.defineProperty(withGetter, "ciphertext", { enumerable: true, get() { getterCalled = true; return packet.ciphertext; } });
  rejected(() => open(withGetter)); assert.equal(getterCalled, false);
  for (const invalid of [Buffer.alloc(31), Buffer.alloc(33), "00".repeat(32), new Uint8Array(32)]) {
    rejected(() => sealSecrets(plaintext, { key: invalid, kid, context }));
    rejected(() => open(packet, { keys: { [kid]: invalid }, context }));
  }
  for (const invalidKid of ["", "_bad", "constructor", "a".repeat(65), "contains space"]) rejected(() => sealSecrets(plaintext, { key, kid: invalidKid, context }));
  for (const invalid of [{ ...context, extra: "x" }, { ...context, app: "" }, { ...context, app: "a".repeat(129) }, { ...context, app: "x\u0000y" }, { ...context, app: "\ud800" }, []]) rejected(() => sealSecrets(plaintext, { key, kid, context: invalid }));
  const plainNull = Object.assign(Object.create(null), packet);
  const nullKeys = Object.assign(Object.create(null), keys);
  assert.equal(open(plainNull, { keys: nullKeys, context }), plaintext);
});

test("rotation reads retained old keys and writes under the selected new key ID", () => {
  const old = seal();
  const newKey = randomBytes(32); const newKid = "key-2026-12";
  const keyring = { ...keys, [newKid]: newKey };
  const current = sealSecrets(plaintext, { key: newKey, kid: newKid, context });
  assert.equal(open(old, { keys: keyring, context }), plaintext);
  assert.equal(open(current, { keys: keyring, context }), plaintext);
  rejected(() => open(current, { keys, context }));
  rejected(() => open(old, { keys: { [newKid]: newKey }, context }));
});

test("error messages never interpolate secret plaintext, caller metadata or crypto failures", () => {
  const sensitive = "DO_NOT_LOG_THIS_SECRET";
  try { sealSecrets(sensitive, { key: "bad", kid: sensitive, context }); assert.fail(); }
  catch (error) {
    assert.ok(error instanceof ShieldSecretsError);
    assert.equal(error.message.includes(sensitive), false);
    assert.equal(error.cause, undefined);
  }
});
