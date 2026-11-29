# Vedoy Shield

Vedoy Shield is a security-toolkit project from Vedoy. This npm package provides two **separate** Node.js interfaces:

- `@vedoy/shield/secrets` — authenticated AES-256-GCM encryption of small server-configuration values using standard Node.js cryptography.
- `@vedoy/shield/transport` (also the package root) — validation and encoding of public VSPE packet structures, **not** transport encryption or session establishment.

## Install

```sh
npm install @vedoy/shield
```

**The package has not yet been published to npm.** Until it is published, developers can install the tested release branch from GitHub:

```sh
npm install github:leandervedoy/vedoy-vspe-transport-shield#release/npm-vedoy-shield
```

## Server secrets

```js
const { randomBytes } = require("node:crypto");
const { sealSecrets, openSecrets } = require("@vedoy/shield/secrets");

const key = randomBytes(32); // Keep in a separate, protected secret store
const kid = "example-key-v1";
const context = { app: "my-server", environment: "production", purpose: "server-config" };
const envelope = sealSecrets(JSON.stringify({ example: "value" }), { key, kid, context });
const original = JSON.parse(openSecrets(envelope, { keys: { [kid]: key }, context }));
```

The encrypted envelope **and the separate decryption key** must be protected. This feature does not encrypt database records, and it has not received an independent security audit. See [the full secrets specification](node/SECRETS.md).

## Transport

```js
import { validatePacket, encodePacket, decodePacket } from "@vedoy/shield/transport";
```

These functions validate packets and encode/decode untrusted wire representations. They do **not** encrypt messages, authenticate peers, establish sessions or make an app post-quantum secure.

## Rust research core

The repository also contains the independent, experimental Rust transport-security core in `rust/vedoy-shield-core/`. This Rust crate is **not shipped in the npm package**. It explores authenticated X25519/ML-KEM-1024 startup, identity pinning and crash-atomic encrypted state. It is **not production-ready** and has not been independently audited. The optional Signal SPQR integration has AGPL-3.0-only obligations requiring review before commercial use.

## Tests and publishing

```sh
npm test
npm run pack:check
```

To publish, the npm scope `@vedoy` must belong to an account or organization with publish permission. After enabling npm two-factor authentication or configuring the supported trusted-publishing flow and reviewing `npm pack --dry-run`, publish from this release branch:

```sh
npm publish --access public
```

Do not publish until permission, package identity, licensing and security review are confirmed. See [security](docs/SECURITY.md), [integration plan](docs/INTEGRATION.md) and [Shield Secrets](node/SECRETS.md).

MIT licensed; copyright (c) 2026 Leander Vedoy.
