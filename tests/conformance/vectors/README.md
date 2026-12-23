# Test vectors

Requests and the answers a Péage server must give them, for checking a server
written in any language against the
[wire format](../../../docs/protocol/wire-format.md). The TypeScript server
runs them in `src/__tests__/vectors.spec.ts`, and the Go server in
`go/vectors_test.go`.

## `canonical-requests.json`

A request, the bucket its time falls in, the canonical bytes and their SHA-256.
Useful to clients as well. `body`, `canonicalBytes` and `clientDataHash` are hex.

## `registrations.json` and `protected-requests.json`

`servers` holds server settings by name. Each entry of `vectors` is one request
to a fresh server:

1. Configure a server with the settings `server` names.
2. Set its clock to `now`, in Unix milliseconds.
3. Put `storedChallenges` and `storedKeys` in its empty store.
4. Send `request`. `target` goes on the request line exactly as written. The
   body is either `body`, as text, or `bodyBase64`. A header with an empty value
   is present and empty, which is not the same as absent.
5. Compare the status and the whole `WWW-Authenticate` header with `response`.
   The header must be absent when `wwwAuthenticate` is.
6. When there is a `registeredKey`, compare it with the stored record.

`/peage/challenge` and `/peage/solve` are the registration endpoints. Every
other path is protected, and its route answers `200`. Call the server's handler
directly: a router such as Go's `http.ServeMux` redirects some of the targets.

### Server settings

| Setting                               | Content                                                        |
| ------------------------------------- | -------------------------------------------------------------- |
| `appAttest.appId`                     | The App ID, `TEAMID.bundle.id`                                 |
| `appAttest.environment`               | `development`, or production when absent                       |
| `playIntegrity.packageName`           | The Android package name                                       |
| `playIntegrity.decryptionKey`         | The AES-256 key from Play Console, base64                      |
| `playIntegrity.verificationKey`       | The P-256 key from Play Console, base64 SPKI DER               |
| `playIntegrity.allowUnrecognizedApps` | Accepts `UNRECOGNIZED_VERSION`; false when absent              |
| `playIntegrity.trustedRoots`          | PEM certificates that replace Google's roots, used when absent |
| `playIntegrity.revokedSerialNumbers`  | Replaces Google's revocation list; lowercase hex               |
| `debugToken`                          | The debug token, if the server has one                         |
| `maxKeyAgeSeconds`                    | How long a key is accepted after its registration              |
| `maxBodyBytes`                        | The body limit on protected routes                             |

A platform that is absent is not enabled. `storedChallenges` hold the challenge
in `value`, the `platform` it was issued for, and `expiresAt` in Unix
milliseconds. `storedKeys` have the fields the wire format lists.

### `referenceError`

How the TypeScript server's error message starts. Other servers don't have to
use the same words, but it tells what a vector is meant to catch: a server that
refuses it for another reason may still have the bug.

### Not covered

A server needs its own tests for:

- using a challenge twice, and issuing one
- `Transfer-Encoding`, and the 128 KiB limit on registration bodies
- downloading the revocation list
- a full URL with a port that isn't a number
- the size limits on App Attest proofs and on Android certificate chains, and
  `authenticatorData` shorter than 37 bytes
- the 5-minute tolerance on certificate start dates
- a certificate with the same extension twice
- the App Attest flags, `signCount`, `credentialId` and nonce prefix. Only Apple
  can sign a proof where just one of them is wrong; every App Attest vector
  derives from one real device.

## `android-chains`

Certificate chains of real phones whose attestation certificate isn't a CA: a
server must accept them up to the challenge, which is unknown. They come from
[Google's verifier](https://github.com/android/keyattestation/tree/main/testdata),
under the [Apache License 2.0](android-chains/LICENSE).

## `redis-records.json`

Challenges and keys with the exact Redis key and value they are stored under, and
values a store must treat as missing. `@peage/store-redis` and the Go
`redisstore` both check them, so they can share one Redis. Changing a value means
changing the format.

## Regenerating

`pnpm generate:vectors`, from `tests/conformance`. It creates new keys each time,
so most of the content changes. `redis-records.json` isn't regenerated.
