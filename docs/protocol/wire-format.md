# Péage wire format

> **This page is only for people writing their own Péage client or server
> in another language.** If you use the Péage packages, you don't need any
> of it. The libraries are meant to be enough on their own, and the
> [README](https://github.com/peage-dev/peage#readme) is the place to
> start.

This page describes what a Péage client and a Péage server send each
other.

The TypeScript packages in the
[repository](https://github.com/peage-dev/peage) are the reference
implementation, and `go/` holds a server in Go. Where this page and the
code disagree, that is a bug in one of them.

## How it works

A phone can create a signing key inside its secure hardware. The private
half never leaves the chip, so nobody can copy it, not even the owner of
the phone. Apple and Google can each certify that such a key was created
on a genuine device, by a given app. Péage is built on those two facts.

The first time the app talks to the server, it creates a key and asks
Apple or Google to certify it. It sends the result to the server, which
checks it and stores the public half of the key. This is the
**registration**, and it happens once per key.

After that, the app signs every request with the key, and the server
checks the signature against the public key it stored. A request without
a valid signature gets a `401`.

![The App Attest flow: the app asks the server for a challenge, has Apple attest its key, registers the key with the server, then signs each request.](../assets/protocol-lifecycle.svg)

The diagram shows iOS. Android takes the same four steps. The only
difference is step 2, where the app gets its proof from the Android
Keystore and from Play Integrity instead of App Attest.

Four terms are used throughout this page:

- The **challenge** is a random string the server hands out in step 1. The
  proof has to contain it, which shows the proof was made for this
  registration and not copied from an older one.
- The **proof** is what the app sends in step 3: the evidence from Apple or
  Google that the key is genuine.
- The **keyId** identifies a key. It is a hash of the public key.
- The **assertion** is the signature the app puts on a request in step 4.

## Conventions

On this page, base64 means the standard alphabet (`+` and `/`) with `=`
padding. base64url means the URL-safe alphabet (`-` and `_`) with no
padding. The symbol `‖` joins two byte strings end to end. When a string is
hashed, its UTF-8 bytes are hashed.

A keyId is the SHA-256 of the key's public point in uncompressed form (the
byte `0x04`, then `x`, then `y`), written in base64. That always gives 43
characters followed by one `=`. The server accepts this spelling and no
other. A keyId in base64url, or without its padding, is a `400`.

Every request carries `X-Peage-Protocol-Version: 0.1.0`, the version of
this format. Servers don't read the header yet. It exists so that a future
server can refuse a major version it doesn't speak.

When Péage refuses a request, the response has a status and no body.

## Registration

Registration takes two calls. The app first asks for a challenge, then
sends it back with its keyId and its proof.

Both calls go to the same origin as the routes the server protects. The
server chooses the two paths. This page uses the defaults,
`/peage/challenge` and `/peage/solve`.

Both take a JSON body of at most 128 KiB, and a larger one is a `413`. The
body must not be compressed: a `Content-Encoding` other than `identity` is
a `415`.

### Asking for a challenge

The app tells the server which platform it runs on:

```http
POST /peage/challenge
Content-Type: application/json
X-Peage-Protocol-Version: 0.1.0

{ "platform": "app-attest" }
```

`platform` is `"app-attest"` or `"play-integrity"`. The server answers with
a challenge:

```http
HTTP/1.1 200 OK
Content-Type: application/json

{ "challenge": "<43 characters of base64url>" }
```

The challenge is 32 random bytes in base64url. The server remembers it
together with the platform it was issued for, and accepts it once, less
than 5 minutes after issuing it.

The server answers `400` when the body isn't valid JSON, when `platform` is
missing or unknown, or when the server doesn't enable that platform.

### Sending the proof

The app sends the challenge back, with its keyId and its proof:

```http
POST /peage/solve
Content-Type: application/json
X-Peage-Protocol-Version: 0.1.0

{
  "platform": "app-attest",
  "challenge": "<the challenge>",
  "keyId": "<the keyId>",
  "proof": "<base64url, see below>"
}
```

`platform` must be the one the challenge was issued for. What `proof`
contains depends on the platform, and the next two sections describe it.

The server works through the request in this order:

1. It checks the shape of the request. The body must be a JSON object
   holding the four fields as strings. The keyId must be in its accepted
   spelling, the challenge must be 43 base64url characters, the proof must
   be base64url, and the platform must be enabled. Anything else is a
   `400`, and the challenge can still be used.
2. It takes the challenge out of its store. If the challenge is unknown,
   already used, expired, or was issued for the other platform, it answers
   `401` with `unknown_challenge`. From here on the challenge is spent,
   even if a later step fails.
3. It verifies the proof. If the proof doesn't hold, it answers `401` with
   `invalid_attestation`.
4. It refuses a keyId that is already registered under the other platform,
   also with `401` and `invalid_attestation`.
5. It stores the key and answers `204`, with no body.

Registering a keyId that is already known, on the same platform, replaces
the stored record.

### The App Attest proof

On iOS the app hashes the challenge with SHA-256 and passes the result to
`DCAppAttestService.attestKey` as the `clientDataHash`. Apple returns an
attestation object in CBOR. The proof is that object in base64url, and
once decoded it must be between 1 KiB and 64 KiB.

Apple documents the format in its
[attestation validation guide](https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide).
The server checks it in five steps.

1. It decodes the CBOR. The result must be a map, and the server reads
   three of its entries: `fmt`, which must equal `"apple-appattest"`,
   `attStmt.x5c`, which must hold exactly two certificates (the leaf, then
   the intermediate), and `authData`, which must be a byte string.
2. It validates the two certificates against Apple's App Attest root, which
   is built into the server. Each certificate must be signed by the next one
   and name it as its issuer. The issuers must be CAs and the leaf must not
   be one. Every certificate must be within its validity period, with 5
   minutes of tolerance on the start date.
3. It checks the keyId against the leaf certificate: the keyId must be the
   hash of the leaf's P-256 public key, as defined in
   [Conventions](#conventions).
4. It checks that the proof was made for this challenge. The leaf carries
   an extension with the OID `1.2.840.113635.100.8.2`. Its value is the six
   bytes `30 24 a1 22 04 20` followed by 32 more, and those 32 bytes must
   equal `SHA-256(authData ‖ SHA-256(challenge))`. There must be exactly
   one such extension.
5. It reads `authData`, whose layout is:

   | Bytes     | Field               | Must be                                   |
   | --------- | ------------------- | ----------------------------------------- |
   | 0 to 31   | rpIdHash            | SHA-256 of the App ID, `TEAMID.bundle.id` |
   | 32        | flags               | bit `0x40` set                            |
   | 33 to 36  | signCount           | zero                                      |
   | 37 to 52  | AAGUID              | see below                                 |
   | 53 to 54  | credentialId length | big-endian                                |
   | 55 onward | credentialId        | the keyId, decoded from base64            |

   The AAGUID tells production from development. A production server
   requires the ASCII bytes `appattest` followed by seven zero bytes. A
   server set up for development requires `appattestdevelop`. Neither
   accepts the other.

The CBOR is decoded strictly. The proof must be a single CBOR item with
nothing after it. Lengths must be definite, and every integer and length
must be in its shortest form. No map may repeat a key. The maps the server
reads must have text keys only, and nothing it reads may be wrapped in a
CBOR tag. A proof that breaks any of these rules is refused like any other
bad proof, with `401` and `invalid_attestation`.

Since iOS 27, `authData` can end with extra bytes after the credential
public key. They are covered in
[The signature on iOS](#the-signature-on-ios). The server doesn't read
them, but it must not strip them before computing the hash in step 4.

### The Play Integrity proof

Android needs two pieces of evidence where iOS needs one. A Play Integrity
verdict says that the app and the device are genuine, but it says nothing
about the key. The Android Keystore can certify that a key was generated
in secure hardware, but not that the app is the one from the Play Store.
Péage asks for both and ties them together.

The app starts by hashing the challenge: `challengeHash =
SHA-256(challenge)`. It generates a P-256 signing key in the Android
Keystore with `challengeHash` as the attestation challenge, so that the
key's certificate is tied to this registration.

It then requests a Play Integrity token. Play Integrity has two kinds of
request, classic and standard, and Péage uses the classic one. The request
carries this nonce:

```
nonce = base64url(SHA-256(challengeHash ‖ SPKI DER of the Keystore key))
```

The nonce ties the verdict to both the challenge and the key. The
reference client sends it with `=` padding, which the server accepts
because it compares the decoded bytes.

The proof is this JSON, in base64url, and at most 16 KiB once decoded:

```json
{ "integrityToken": "<the token>", "certificateChain": ["<base64 DER>", "..."] }
```

`certificateChain` is the key's certificate chain as the Keystore returns
it, leaf first and Google's root last, with at most 8 certificates. Each
one is DER in standard base64. base64url is not accepted here.

The server checks the proof in six steps.

**1. The certificate chain.** The last certificate must carry the public
key of one of Google's attestation roots, which are built into the server. The
server swaps it for its own copy, because devices sometimes send an old,
expired copy of the root. No other certificate may carry that key. The
chain needs at least two certificates. Each must be signed by the next one
and name it as its issuer, and the leaf must not be a CA. The issuers must
be CAs, with `keyCertSign` if they have a key usage. The one that issued
the leaf is exempt from both: on some phones, such as the Pixel 2, the
factory certificate says it isn't a CA and has no `keyCertSign`.
Libraries that validate X.509 chains refuse these phones.

Dates are checked on every certificate except the leaf, whose dates are
set by the device and prove nothing. Each must have reached its start
date, with 5 minutes of tolerance. Whether it may be past its end date
depends on how the device got its certificates. Older devices had them
installed at the factory. They can never be renewed, and Google's guidance
is to keep trusting them after they expire. Newer devices fetch
short-lived certificates over the network, and for those an expired
certificate is refused. The server tells the two apart by looking at the
certificate just below the root: on a factory chain, its subject name has
a `serialNumber` attribute.

Google has two roots today, an RSA one and a P-384 one named
`Key Attestation CA1`.

**2. The key description.** The leaf carries an extension with the OID
`1.3.6.1.4.1.11129.2.1.17`, in which the secure hardware describes the
key. No other certificate in the chain may carry one. This rule is
essential: without it, a device could use its attested key to issue a
certificate with a false description. Google documents the
[schema](https://source.android.com/docs/security/features/keystore/attestation).
The server checks that:

- the attestation's security level and the key's security level are each
  TrustedEnvironment or StrongBox
- `attestationChallenge` equals `challengeHash`
- in the hardware-enforced list, `origin` (tag 702) is GENERATED, and
  `rootOfTrust` (tag 704) reports a locked device with verified boot
- in the software-enforced list, `attestationApplicationId` (tag 709)
  names the server's configured package

The server ignores the other tags. A true `deviceLocked` should be encoded
as `0xff`, as DER requires, but any byte other than zero counts as true:
Google's own parser tolerates it.

**3. The keyId.** It must be the hash of the leaf's public key.

**4. The token.** The token is a compact JWE (`alg: A256KW`,
`enc: A256GCM`, with the ASCII protected header as additional data). The
server decrypts it with the decryption key from Play Console. Inside is a
compact JWS (`alg: ES256`, with a raw `r ‖ s` signature), which it verifies
with the verification key from Play Console. The payload of the JWS is the
verdict.

**5. The verdict.** The server checks that:

- `requestDetails.requestPackageName` and `appIntegrity.packageName` are
  both the configured package
- `requestDetails.nonce` decodes to the same 32 bytes as the nonce above,
  computed from the leaf's public key
- `requestDetails.timestampMillis` is at most 10 minutes old and at most 5
  minutes in the future
- `appIntegrity.appRecognitionVerdict` is `PLAY_RECOGNIZED`. A server set
  up to accept development builds also takes `UNRECOGNIZED_VERSION`.
- `deviceIntegrity.deviceRecognitionVerdict` contains
  `MEETS_DEVICE_INTEGRITY`
- `appIntegrity.certificateSha256Digest` and the key description's
  `attestationApplicationId` have at least one signing-certificate digest
  in common

The last check is what ties the two pieces of evidence together. Without
it, a verdict from the real app could be paired with a key generated by a
re-signed copy.

**6. Revocation.** No certificate in the chain may be on
[Google's revocation list](https://android.googleapis.com/attestation/status).
The list is a JSON object whose `entries` are keyed by certificate serial
number, in lowercase hex without leading zeros. A certificate is refused
as soon as its serial number is in there, whatever status the entry
gives. A certificate with a negative serial number is refused too: the
list has no way to name it.

The server decrypts the token itself, so the revocation list is the only
thing it ever fetches from the outside, and iOS registrations need no
outbound access at all. Decrypting locally has a cost: it only works with
classic requests, and Play Console only hands out the two keys once the
app is available on Google Play.

### What the server keeps

After a successful registration the server stores one record per key:

| Field                                 | Content                                                                     |
| ------------------------------------- | --------------------------------------------------------------------------- |
| `keyId`                               | The keyId.                                                                  |
| `platform`                            | `"app-attest"` or `"play-integrity"`, as sent to `/peage/solve`.            |
| `appId`                               | The App ID (`TEAMID.bundle.id`) or the Android package name.                |
| `publicKey`                           | The key's public half, taken from the leaf certificate, as base64 SPKI DER. |
| `environment`                         | `"development"` or `"production"`.                                          |
| `attestedAt`                          | When the registration was accepted, in Unix milliseconds.                   |
| `expiresAt`                           | The first moment the key is refused. Absent if keys never expire.           |
| `attestationCertificateSerialNumbers` | Android only. The chain's serial numbers, for later revocation checks.      |

The serial numbers go from the leaf to the root, spelled as in Google's
revocation list: lowercase hex without leading zeros. The last one is that
of the server's own copy of the root, not of the copy the device sent.

`environment` is `"development"` when the key was accepted under a
development setting: an Xcode build on iOS, a build Play doesn't recognize
on Android. The server records it but doesn't look at it again, so such a
key keeps working if the server is later switched to production settings.
Keep development keys in a separate store.

## Signing a request

Once registered, the app adds three headers to every request it sends to
a protected route:

```http
GET /api/hello
X-Peage-KeyId: <the keyId>
X-Peage-Assertion: <the assertion, in base64url>
X-Peage-Protocol-Version: 0.1.0
```

The assertion is a signature, made by the device key, over a hash of the
request called the `clientDataHash`. The client builds that hash from the
request it is about to send. The server rebuilds it from the request it
received. If the two differ, the signature doesn't verify.

### What is signed

The hash is built in two steps:

```
canonical_bytes = peage-request-v1\n${bucket}\n${METHOD}\n${path}\n${sha256(body)}
clientDataHash  = sha256(canonical_bytes)
```

The canonical bytes are five parts separated by four line feeds (`0x0A`):

- `peage-request-v1`, a fixed tag.
- The bucket, a timestamp rounded down to 30 seconds, as a decimal number
  with no leading zeros. See [The time bucket](#the-time-bucket).
- The HTTP method in uppercase letters.
- The path and query, exactly as they appear on the request line. See
  [The path](#the-path).
- The SHA-256 of the body, as 32 raw bytes, not hex and not base64. See
  [The body](#the-body).

Headers are not signed. That includes `Content-Type` and `Authorization`.
A signature therefore says nothing about who the user is, and anything
that must not be changed in transit has to be in the path or the body.

For example, a `GET /api/hello` with no body, in bucket `1779742950`,
gives these 75 bytes:

```
peage-request-v1\n1779742950\nGET\n/api/hello\n<the 32 bytes of sha256("")>
```

Their SHA-256, the `clientDataHash`, is
`07bcb302abc4691f87ec39ba843c073f3945f74a254021534deed321b0ae9422`.

### The time bucket

The bucket limits how long a signature is good for. It is never sent. The
client and the server each compute it from their own clock:

```
bucket = floor(unixSeconds / 30) * 30
```

The server reads its clock once, when it starts handling the request and
before it reads the body, so that a slow upload doesn't age the signature.
It then tries three buckets: the current one, the one before and the one
after. That tolerates 30 seconds of difference between the two clocks in
either direction.

As a result, a signature made in bucket `b` is accepted while the server's
clock is between `b - 30` and `b + 60`. When both clocks are accurate,
that is 30 to 60 seconds after signing.

A client whose clock is further off, or whose request arrives later than
that, is refused with `invalid_signature`. The `Date` header of the
refusal gives it the server's time, to compute the bucket from and sign
again. `Date` is only as trustworthy as the connection: whoever can forge
a response can obtain a signature that becomes valid at a later time, for
the request the client was sending.

Inside that window the same signature is accepted as many times as it is
sent. Péage does not try to prevent that: its job is to keep out callers
that have no registered device, and a repeated request reaches nothing its
sender couldn't already ask for. A route that must not run twice needs its
own protection, such as an idempotency key placed in the body or the path,
where the signature covers it.

### The path

The path is the request-target from the HTTP request line: the path
itself, then `?` and the query when there is one. The server uses it as it
arrives. It does not decode percent-escapes or resolve `..`, so `/a/../b`
and `/a/%2e%2e/b` are two different paths. The client must sign exactly
what its HTTP stack will send, and a proxy in front of the server must not
rewrite it.

Two things are refused with a `400`: a method that isn't made of uppercase
letters, and a path that contains a carriage return or a line feed.

HTTP/1.1 also allows a request line with a full URL, such as
`GET http://host/api/hello?x=1 HTTP/1.1`. The server reduces it to the
usual form before verifying, by dropping the scheme and the host and
keeping the rest untouched. If nothing is left, or what is left starts
with `?`, it puts a `/` in front: `http://host` becomes `/`, and
`http://host?x=1` becomes `/?x=1`.

The server only does this for `http://` or `https://` followed by a host
and an optional numeric port. The host is either a name made of letters,
digits, `.` and `-`, or an IP address in brackets. Anything else is a
`400`: another scheme, a user name before the host, an empty or
non-numeric port, or any other character in the host. HTTP libraries
disagree on how to read those, so the server refuses them.

The server must hand the request to the route under the same path it
verified. If a router rewrites the path after the check, a request signed
for one route can end up on another.

### The body

The hash covers the body as the application sees it, before the HTTP stack
compresses or chunks it. A request with no body uses the hash of the empty
string.

This matters because of React Native. When an app sets
`Content-Encoding: gzip` on a text body, React Native compresses it after
the client has already signed the request. The server therefore has to
undo the compression before it hashes.

On protected routes the server accepts `Content-Encoding: gzip` and
`deflate` (the zlib format), in any letter case. A missing header, or
`identity`, means no compression. Anything else is a `415`, and that
includes `br`, a list such as `gzip, deflate`, and a header with an empty
value. Brotli is left out on purpose: its decoder can need up to 16 MiB of
memory per request, against about 32 KiB for gzip, and nothing in React
Native produces it.

The decoded body has a size limit, which the server chooses per route. A
body over the limit is a `413`, whether it is too large as received or
only once decompressed. A body that fails to decompress is a `400`, and so
is one with extra bytes after the compressed data. A gzip body may hold
several members one after the other. A body of zero bytes is accepted as
empty, even when the header announces gzip.

`Transfer-Encoding` may be absent or `chunked`. Any other value, such as
`gzip, chunked`, is a `501`. This rule applies to the two registration
endpoints as well.

### The signature on iOS

The client passes the `clientDataHash` to
`DCAppAttestService.generateAssertion`. Apple returns a CBOR map with two
byte strings, `authenticatorData` and `signature`. The assertion is that
map.

The server decodes it with the same strictness as the registration proof.
`authenticatorData` starts with a 37-byte header:

```
rpIdHash (32 bytes) | flags (1 byte) | signCount (4 bytes, big-endian)
```

The server requires at least those 37 bytes, and requires the first 32 to
be the SHA-256 of the App ID. It then verifies the signature, which is a
DER-encoded ECDSA P-256 signature over this value:

```
nonce = SHA-256(authenticatorData ‖ clientDataHash)
```

There is a trap here. Apple's signing API hashes its input once more, so
what ECDSA actually signs is `SHA-256(nonce)`. The verifier must pass
`nonce` as the message to an ordinary ECDSA-with-SHA-256 call (in Node,
`crypto.verify('sha256', nonce, publicKey, signature)`). A verifier that
treats `nonce` as the finished digest rejects every genuine request.

The server doesn't read the flags or the counter. Apple increments
`signCount` on every assertion, and a server could refuse a counter that
doesn't grow. Péage doesn't, for the reason given in
[The time bucket](#the-time-bucket): it accepts that a request can be
repeated for a short time.

Before iOS 27, `authenticatorData` was exactly the 37-byte header. Since
iOS 27, Apple can append a CBOR map after it. An assertion captured on
iOS 27 has 99 bytes of `authenticatorData`: the header, with flags `0xc0`,
then a 62-byte map with the keys `apple_bundle_version_01` and
`apple_validation_category_01`. The same map can follow the credential
public key in a registration proof.

A verifier doesn't have to read that map, and the reference server
doesn't. But the map is part of what Apple signed. A verifier MUST accept
an `authenticatorData` longer than 37 bytes, and MUST hash all of it. One
that keeps only the first 37 bytes computes the wrong nonce and rejects
every device on iOS 27.

### The signature on Android

The Keystore key signs the `clientDataHash` with `SHA256withECDSA`, which
hashes it once more before signing. The assertion is the resulting DER
signature. The server verifies it as an ECDSA signature with SHA-256 over
the `clientDataHash`, using the stored public key.

Play Integrity plays no part here. It is only used at registration.

## Verifying a request

The server goes through a protected request in a fixed order and answers
with the first failure it meets. The order matters: two servers that check
the same things in a different order give different answers to the same
bad request.

1. If `X-Peage-KeyId` or `X-Peage-Assertion` is missing or empty, the
   answer is `401`.
2. If the assertion isn't base64url, the answer is `400`.
3. If the request line holds a full URL the server doesn't accept, the
   answer is `400`.
4. The server reads its clock.
5. If the keyId doesn't have its one accepted spelling, the answer is
   `400`.
6. If the method or the path is refused, the answer is `400`.
7. The server looks up the key. If it has none, or the key has expired,
   the answer is `401` with `unknown_key`.
8. The server checks that it still accepts this key. If the key's platform
   is no longer enabled, the answer is `400`. If the key was registered by
   another app, or, on Android, one of its certificates has since been
   revoked, the answer is `401` with `unknown_key`.
9. The server reads the body. The answer is `501` for a transfer coding it
   doesn't support, `415` for a content coding it doesn't support, `413`
   for a body over the limit, and `400` for one that doesn't decompress.
10. The server verifies the signature, using the verifier of the platform
    it stored for this key. It never takes the platform from the request.
    If no bucket matches, the answer is `401` with `invalid_signature`.
11. The request goes to the route.

Everything up to step 8 is decided from the headers alone. A caller with
no registered key never makes the server read or decompress a body.

### The debug token

Simulators and emulators can't produce a proof, so they can't register.
For development, a server can be given a debug token, a shared secret of
at least 32 characters. A request may then carry it in place of the keyId
and the assertion:

```http
POST /api/hello
X-Peage-Debug-Token: <the token>
X-Peage-Protocol-Version: 0.1.0
```

When the server has a token and this header is present and not empty, the
server ignores the other two headers. It compares the header with its
token in constant time. If they match, it reads the body and passes the
request to the route with no key and no signature. If they don't, it
answers `401` with `invalid_signature`. In every other case, whether the
header is missing or empty or the server has no token, the request is
verified in the normal way.

The token replaces every check on this page, so it must never reach a
server that real users can reach. The reference server refuses to start
with a token unless each platform it enables is set up for development.

## Responses

| Status | When                                                                              |
| ------ | --------------------------------------------------------------------------------- |
| `200`  | The challenge was issued.                                                         |
| `204`  | The key was registered.                                                           |
| `400`  | The request is malformed, or its platform is disabled.                            |
| `401`  | A header is missing, or a challenge, a proof, a key or a signature was refused.   |
| `413`  | The body is over the size limit, as received or once decompressed.                |
| `415`  | The `Content-Encoding` isn't supported.                                           |
| `500`  | The server itself failed, for example because its store is down. Never a verdict. |
| `501`  | The `Transfer-Encoding` isn't supported.                                          |

Every `401` carries a `WWW-Authenticate` header, as HTTP requires. When a
protected request arrives without its keyId or its assertion, the value is
just `Peage`. Otherwise it names the reason, in exactly this form, with one
space and nothing else:

```http
WWW-Authenticate: Peage error="unknown_key"
```

The status alone wouldn't be enough for a client. A `401` can mean that
the key is gone and the client should register again, or that the
signature is wrong and the client should sign again with the server's
time. The client has to tell the two apart.

A `401` should also carry the standard `Date` header, set from the clock
the server verifies with. Most HTTP servers add it on their own. A proxy
that replaces it must have its clock in sync with the server's.

| `error`               | Meaning                                                                                                                          | What the reference client does                                                                         |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `unknown_key`         | The server has no usable key under this keyId. It never had one, or it expired, or it was revoked, or it belongs to another app. | Registers a new key, signs again with the time in `Date`, and sends the request again, once.           |
| `invalid_signature`   | The key is known, but the signature doesn't verify.                                                                              | Keeps its key, signs again with the time in `Date` if there is one, and sends the request again, once. |
| `unknown_challenge`   | The challenge is unknown, already used or expired.                                                                               | Fails the registration.                                                                                |
| `invalid_attestation` | The proof was refused.                                                                                                           | Fails the registration.                                                                                |

## What an implementation needs

A client needs SHA-256 and the platform's own APIs. The platform does the
signing.

A server that only verifies requests needs SHA-256, ECDSA P-256, a CBOR
decoder for iOS assertions, and gzip and zlib decompression.

A server that also handles registrations needs, in addition:

- X.509 chain validation with ECDSA P-256 and P-384, over SHA-256 or
  SHA-384, and RSA PKCS#1 v1.5 with SHA-256 for Google's RSA root
- a DER parser, to read the certificate extensions
- AES-256 key unwrap and AES-256-GCM, to decrypt the Play Integrity token
- Apple's App Attest root, from
  `https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem`,
  and Google's attestation roots, from
  `https://android.googleapis.com/attestation/root`

The repository has
[test vectors](https://github.com/peage-dev/peage/tree/main/tests/conformance/vectors):
requests, valid and not, with the answer a server must give to each.

## Notes on the reference implementation

The rest of this page describes choices made by the TypeScript packages.
Another implementation is free to make different ones.

### Key expiry

The reference server stops accepting a key 30 days after its registration.
The setting is `maxKeyAgeSeconds`. The expiry is computed from
`attestedAt` and the current setting each time, so shortening the setting
also applies to keys that are already registered. When the key expires,
the client gets `unknown_key` and registers again without the app
noticing.

### Body limits

The limit for protected routes is 1 MiB unless the route sets another one.

When a body is over its limit, the server keeps reading it and throws the
bytes away, up to three times the limit, so that the client can finish
sending and read the `413`. Past that point, and whenever it refuses a
request before reading its body, it answers with `Connection: close` and
closes the connection. The client may then see the connection drop before
it reads the response.

After a request is verified, the server parses the body if its
`Content-Type` is JSON, and answers `400` if it doesn't parse.

Node's HTTP parser refuses some `Transfer-Encoding` values before Péage
sees the request. For a value it can't frame, such as `gzip` on its own or
`chunked, chunked`, Node answers `400` itself and closes the connection.

### Routing in Express

The server verifies Express's `req.originalUrl`, which is the raw
request-target, including the path a router is mounted on. Express does
not always route on that same string. For a request line with a full URL,
or a target that contains `#`, Express goes through Node's `url.parse`,
which drops the fragment and turns `\` into `/`. A request signed for
`/files\secret#` is routed to `/files/:name`. Keep this in mind for routes
whose paths can contain such characters.

Since Node 26, `url.parse` also refuses a full URL with a port that isn't a
number. Express then answers `404` before Péage sees the request, instead
of the `400` described in [The path](#the-path).

### The revocation list

The server starts downloading Google's revocation list when it is created.
If the download fails it tries again after one second, then doubles the
wait after each failure, up to five minutes. There is no timer: a new
attempt is made when a request needs the list.

A downloaded list is considered fresh for as long as Google's response
allows (`Cache-Control: max-age` minus `Age`), but never less than five
minutes or more than seven days. Without that header it is fresh for an
hour. Once it is no longer fresh, the next request triggers a refresh in
the background and is served from the list the server already has.

If refreshing keeps failing, the server goes on using its list for one
more day. After that, Android registrations fail with a `500` until a
download succeeds. It is a `500` and not a `401` because the server
doesn't know anything against the device. It only knows it couldn't
check.

Signed requests are treated more leniently than registrations. They use
the last list the server managed to load, however old. If no list has
ever loaded, they wait for the first download to finish, and if it failed
they skip the revocation check.

The list is about 200 KB.

### The client

The reference client keeps one key per server `baseUrl`. It registers on
the first request, and again whenever the server answers `unknown_key` or
the device has lost the key, which happens after a reinstall or a restore
from backup.

Before signing, it normalizes the path so that it signs what will really
be sent. It removes the fragment, an empty query (`/check?` becomes
`/check`), and `.` and `..` segments, including when they are spelled
`%2e`. It leaves existing percent-escapes alone and percent-encodes, as
UTF-8 with uppercase hex, every character other than
`A-Z a-z 0-9 - . _ ~ ! $ & ( ) * + , ; = : @ /`, plus `?` in the query.

It only sends `Content-Encoding: gzip` or `identity`, and `gzip` only on
text bodies, because those are the cases where it knows what React Native
will do to the body.

A registration that fails is not retried by itself. The next request
starts a new one. After `maxRegistrationAttempts` failures in a row (3 by
default) the client stops trying, until the app calls `clearKey()` or
restarts. Network errors don't count towards that limit.
