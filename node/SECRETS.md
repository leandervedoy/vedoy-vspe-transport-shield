# Shield server-secrets envelope v1

This Node.js extension encrypts a small server configuration using standard
AES-256-GCM from `node:crypto`. It is separate from the experimental VSPE v3
transport protocol and the Rust `EncryptedAtomicStore` format. No protocol,
key exchange or custom cipher from that research implementation is used here.

The extension is new, has automated interoperability and negative tests, and
has **not received an independent security audit**. It is not a key vault,
hardware security module, end-to-end messaging system or post-quantum claim.
Rust core version 0.3.0 is unchanged; Node package version 0.4.0 adds the
`/secrets` subpath while preserving the existing default transport exports.

## Interface

```js
const { sealSecrets, openSecrets } =
  require('@vedoy/vspe-transport-shield/secrets');

// Supply a separately generated, random 32-byte Buffer through your trusted
// secrets facility. Never commit, log or send it to a browser.
const context = {
  app: 'nav-gjengen',
  environment: 'production',
  purpose: 'server-config',
};
const kid = 'nav-prod-2026-11';

const envelope = sealSecrets(JSON.stringify(serverConfig), { key, kid, context });
const restored = JSON.parse(openSecrets(envelope, {
  keys: { [kid]: key },
  context,
}));
```

`sealSecrets(plaintext, {key, kid, context})` accepts a well-formed UTF-8 string
of at most **16,384 encoded bytes** and a **32-byte Buffer** key. It returns a
frozen, JSON-serializable envelope. Empty text is permitted. Caller-supplied
nonces are forbidden; each call generates a random 12-byte IV.

`openSecrets(envelope, {keys, context})` accepts a key map with 1–32 entries
whose values are 32-byte Buffers. It selects only the exact authenticated
`kid`; an unknown key fails. It returns a string only after the full 16-byte
authentication tag has verified and strict UTF-8 decoding succeeds. It does
not parse JSON, validate application settings, set environment variables or
fall back to a plaintext configuration.

`kid` is 1–64 ASCII letters, digits, dots, underscores or hyphens, starting with
a letter or digit. Reserved prototype property names are rejected. Context has
exactly `app`, `environment` and `purpose`, each a nonempty, well-formed UTF-8
string of at most 128 encoded bytes and no ASCII control characters. All
records must have `Object.prototype` or a null prototype, data properties,
and no unexpected, symbol, hidden or accessor properties.

Every failure throws `ShieldSecretsError` with code `SHIELD_SECRETS_ERROR` and
a generic message. Plaintext, key values and underlying crypto errors are not
interpolated into errors. Callers must also avoid logging input configuration.

## Exact wire format

The envelope has exactly these fields:

```json
{
  "v": 1,
  "alg": "A256GCM",
  "kid": "nav-prod-2026-11",
  "iv": "canonical-unpadded-base64url-of-12-bytes",
  "tag": "canonical-unpadded-base64url-of-16-bytes",
  "ciphertext": "canonical-unpadded-base64url"
}
```

Ciphertext has the same byte length as the input and is at most 16,384 bytes.
Unknown fields, other versions or algorithms, padding, whitespace,
noncanonical base64url pad bits, invalid field lengths and missing keys fail.
The tag is stored separately from ciphertext.

Additional authenticated data is the UTF-8 encoding of `JSON.stringify()` of
this fixed-position tuple, with no extra whitespace:

```text
["vedoy/shield/server-secrets",1,"A256GCM",kid,context.app,context.environment,context.purpose]
```

The caller supplies the expected context independently; it must not accept a
context supplied by an attacker alongside the envelope. The context binds the
configuration to its application, environment and purpose. `kid`, algorithm,
version and scheme are also authenticated. Field order in a caller's context
object does not change this tuple. This format is **not interoperable with
VSPE v3 or Shield Rust's AES-256-GCM-SIV snapshots**.

## Deployment and rotation

1. Generate a dedicated 32-byte random wrapping key. Do not reuse an account
   password, session-signing secret, PIN or a key from another application.
2. Seal only the intended server settings in a trusted local or deployment
   process. Validate the resulting plaintext settings again after opening.
3. Store the sealed envelope and its wrapping key separately in the approved
   production secrets facility. Keep both out of source, build output, public
   environment variables, browser code and routine logs. Limit access.
4. Load and authenticate the envelope on the server. Missing or incorrect
   configuration must disable the dependent service; do not silently use
   hardcoded credentials or a plaintext fallback.
5. To rotate, add a new key ID, retain old keys only while old envelopes or
   deployments still need them, and seal the configuration with the new key.
   Verify the new deployment before retiring old keys. Rotating this wrapping
   key does not require changing the contained session secret or database
   password.

Encryption protects an envelope whose wrapping key remains unavailable to an
attacker. A running application necessarily has access to its decrypted
configuration. Someone who controls that runtime or can read both the sealed
value and wrapping key can recover it. Storing both in one hosting account does
not protect against a full compromise of that hosting account. This is also
not a replacement for TLS, host secret storage or database access controls.

The extension encrypts the settings supplied to it, not the database records
those settings allow the application to access. It offers authentication but
does not itself prevent replay of an older valid configuration; applications
needing rollback protection require a trusted, separately checked revision.
Loss of every usable wrapping key makes the envelope unrecoverable. Keep
separately protected recovery material according to your operations policy.

Temporary Buffer copies are cleared after use where possible. JavaScript
strings, V8 and OpenSSL may retain other copies; absolute memory erasure is not
guaranteed. The module does not mutate the caller's key Buffers.

## Verification

Run `npm test` and `npm run pack:check`. Tests include an independently produced
Python `cryptography` AESGCM fixture, standard Node AES-GCM decryption,
tampering of every envelope field, wrong context/key, canonical encodings,
Unicode and size boundaries, unsafe object shapes, random nonces, and rotation.
Test fixtures are public test values, never real configuration or credentials.

References: [Node crypto](https://nodejs.org/api/crypto.html),
[NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final).
