"use strict";

/**
 * Vedoy Shield server-secrets envelope v1.
 * Standard Node/OpenSSL AES-256-GCM; separate from the experimental VSPE v3
 * protocol and its Rust local-file storage format. This is not E2EE, a key
 * vault, post-quantum messaging, or a claim of an independent security audit.
 */
const { createCipheriv, createDecipheriv, randomBytes } = require("node:crypto");
const { TextDecoder } = require("node:util");

const SECRETS_VERSION = 1;
const SECRETS_ALGORITHM = "A256GCM";
const MAX_SECRETS_PLAINTEXT_BYTES = 16 * 1024;
const SCHEME = "vedoy/shield/server-secrets";
const ENVELOPE_FIELDS = ["v", "alg", "kid", "iv", "tag", "ciphertext"];
const CONTEXT_FIELDS = ["app", "environment", "purpose"];
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class ShieldSecretsError extends Error {
  constructor() {
    super("Shield could not process the secrets envelope.");
    this.name = "ShieldSecretsError";
    this.code = "SHIELD_SECRETS_ERROR";
  }
}

function reject() { throw new ShieldSecretsError(); }

// Require ordinary data records. Reject custom prototypes, symbol/hidden
// properties and accessors rather than invoking application-supplied getters.
function recordValues(input, exactFields) {
  if (!input || typeof input !== "object" || Array.isArray(input)) reject();
  const prototype = Object.getPrototypeOf(input);
  if (prototype !== Object.prototype && prototype !== null) reject();
  const fields = Reflect.ownKeys(input);
  if (fields.some((field) => typeof field !== "string")) reject();
  if (exactFields && (fields.length !== exactFields.length || !exactFields.every((field) => fields.includes(field)))) reject();
  const result = Object.create(null);
  for (const field of fields) {
    const descriptor = Object.getOwnPropertyDescriptor(input, field);
    if (!descriptor || !Object.hasOwn(descriptor, "value") || !descriptor.enumerable) reject();
    result[field] = descriptor.value;
  }
  return result;
}

function validKid(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value) || ["__proto__", "constructor", "prototype"].includes(value)) reject();
  return value;
}

function validContext(input) {
  const context = recordValues(input, CONTEXT_FIELDS);
  for (const field of CONTEXT_FIELDS) {
    const value = context[field];
    if (typeof value !== "string" || value.length === 0 || Buffer.byteLength(value, "utf8") > 128 || /[\u0000-\u001f\u007f]/u.test(value) || Buffer.from(value, "utf8").toString("utf8") !== value) reject();
  }
  return context;
}

function aad(kid, context) {
  // Fixed order and ordinary JSON strings make the authenticated context
  // deterministic without relying on caller object-property order.
  return Buffer.from(JSON.stringify([
    SCHEME, SECRETS_VERSION, SECRETS_ALGORITHM, kid,
    context.app, context.environment, context.purpose,
  ]), "utf8");
}

function validKey(value) {
  if (!Buffer.isBuffer(value) || value.length !== 32) reject();
  return value;
}

function decodeBase64Url(value, minimum, maximum) {
  if (typeof value !== "string" || value.length > Math.ceil(maximum * 4 / 3) || !/^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2}|[A-Za-z0-9_-]{3})?$/.test(value)) reject();
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length < minimum || bytes.length > maximum || bytes.toString("base64url") !== value) reject();
  return bytes;
}

/**
 * Encrypt one well-formed UTF-8 string (0–16 KiB).
 * @param {string} plaintext
 * @param {{key: Buffer, kid: string, context: {app:string, environment:string, purpose:string}}} options
 * @returns {{v:1, alg:'A256GCM', kid:string, iv:string, tag:string, ciphertext:string}}
 */
function sealSecrets(plaintext, options) {
  let key;
  let input;
  try {
    const params = recordValues(options, ["key", "kid", "context"]);
    const kid = validKid(params.kid);
    const context = validContext(params.context);
    validKey(params.key);
    if (typeof plaintext !== "string" || Buffer.byteLength(plaintext, "utf8") > MAX_SECRETS_PLAINTEXT_BYTES) reject();
    input = Buffer.from(plaintext, "utf8");
    if (input.toString("utf8") !== plaintext) reject();
    key = Buffer.from(params.key);
    // Callers cannot supply a nonce. A fresh CSPRNG nonce is created per seal.
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    cipher.setAAD(aad(kid, context));
    const ciphertext = Buffer.concat([cipher.update(input), cipher.final()]);
    return Object.freeze({
      v: SECRETS_VERSION,
      alg: SECRETS_ALGORITHM,
      kid,
      iv: iv.toString("base64url"),
      tag: cipher.getAuthTag().toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
    });
  } catch {
    throw new ShieldSecretsError();
  } finally {
    if (key) key.fill(0);
    if (input) input.fill(0);
  }
}

/**
 * Authenticate and decrypt an envelope. No plaintext is returned until the
 * GCM authentication tag and the caller's exact context both verify.
 * @param {object} envelope
 * @param {{keys: Record<string, Buffer>, context: {app:string, environment:string, purpose:string}}} options
 * @returns {string}
 */
function openSecrets(envelope, options) {
  let key;
  let partial;
  let final;
  let plaintext;
  try {
    const packet = recordValues(envelope, ENVELOPE_FIELDS);
    if (packet.v !== SECRETS_VERSION || packet.alg !== SECRETS_ALGORITHM) reject();
    const kid = validKid(packet.kid);
    const params = recordValues(options, ["keys", "context"]);
    const context = validContext(params.context);
    const keys = recordValues(params.keys);
    const ids = Object.keys(keys);
    if (ids.length < 1 || ids.length > 32) reject();
    for (const id of ids) { validKid(id); validKey(keys[id]); }
    if (!Object.hasOwn(keys, kid)) reject();
    const iv = decodeBase64Url(packet.iv, 12, 12);
    const tag = decodeBase64Url(packet.tag, 16, 16);
    const ciphertext = decodeBase64Url(packet.ciphertext, 0, MAX_SECRETS_PLAINTEXT_BYTES);
    key = Buffer.from(keys[kid]);
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    decipher.setAAD(aad(kid, context));
    decipher.setAuthTag(tag);
    partial = decipher.update(ciphertext);
    final = decipher.final();
    plaintext = Buffer.concat([partial, final]);
    if (plaintext.length > MAX_SECRETS_PLAINTEXT_BYTES) reject();
    return decoder.decode(plaintext);
  } catch {
    // Do not distinguish an unknown key, invalid context, malformed input or
    // failed tag, and never include caller data or underlying crypto errors.
    throw new ShieldSecretsError();
  } finally {
    if (key) key.fill(0);
    if (partial) partial.fill(0);
    if (final) final.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

module.exports = Object.freeze({
  sealSecrets, openSecrets, ShieldSecretsError,
  SECRETS_VERSION, SECRETS_ALGORITHM, MAX_SECRETS_PLAINTEXT_BYTES,
});
