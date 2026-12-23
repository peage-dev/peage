import type { AttestedKeyRecord } from '@peage/express'

import {
  type AuthenticateError,
  formatAuthenticateHeader,
  HTTP_HEADER_ASSERTION,
  HTTP_HEADER_DEBUG_TOKEN,
  HTTP_HEADER_KEY_ID,
  PLATFORM_APP_ATTEST,
  PLATFORM_PLAY_INTEGRITY,
  toBase64,
  toBase64url,
} from '@peage/protocol'
import {
  clientDataHashOf,
  createKeyAttestationRoot,
  createPlayIntegrityKeys,
  flipLastByte,
  IOS_27_ASSERTION,
  IOS_27_AUTHENTICATOR_EXTENSIONS,
  IOS_27_DEVICE,
  keyIdFor,
  type RequestToSign,
  signAppAttestRequest,
  signPlayIntegrityRequest,
} from '@peage/tests'
import { encode } from 'cbor2'
import { generateKeyPairSync, sign } from 'node:crypto'
import { brotliCompressSync, deflateRawSync, deflateSync, gzipSync } from 'node:zlib'

import type { HttpVector, HttpVectorFile, VectorServer } from './types.ts'

import { spkiOf } from './keys.ts'
import { malformedEncodingsOf } from './malformedCbor.ts'

const NOW = Date.parse('2026-12-01T12:00:10Z')
const BUCKET = Date.parse('2026-12-01T12:00:00Z') / 1000
const APP_ID = 'ABCDE12345.dev.peage.vectors'
const PACKAGE_NAME = 'dev.peage.vectors'
const KEY_AGE_SECONDS = 30 * 24 * 60 * 60
const MAX_BODY_BYTES = 1024
const REVOKED_SERIAL_NUMBER = 'bad5e7'
const DEBUG_TOKEN = 'vectors-debug-token-0123456789abcdef'
const HELLO = Buffer.from('{"hello":"world"}')
const NO_BODY = Buffer.alloc(0)

const ACCEPTED = { status: 200 }
const MALFORMED = { status: 400 }

function unauthorized(error?: AuthenticateError): HttpVector['response'] {
  return { status: 401, wwwAuthenticate: formatAuthenticateHeader(error) }
}

function lifetimeFrom(attestedAt: number): Pick<AttestedKeyRecord, 'attestedAt' | 'expiresAt'> {
  return { attestedAt, expiresAt: attestedAt + KEY_AGE_SECONDS * 1000 }
}

const iosKeys = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const androidKeys = generateKeyPairSync('ec', { namedCurve: 'P-256' })

const iosKey: AttestedKeyRecord = {
  keyId: keyIdFor(iosKeys.publicKey),
  platform: PLATFORM_APP_ATTEST,
  appId: APP_ID,
  environment: 'production',
  publicKey: spkiOf(iosKeys.publicKey),
  ...lifetimeFrom(NOW - 60_000),
}

const androidKey: AttestedKeyRecord = {
  keyId: keyIdFor(androidKeys.publicKey),
  platform: PLATFORM_PLAY_INTEGRITY,
  appId: PACKAGE_NAME,
  environment: 'production',
  publicKey: spkiOf(androidKeys.publicKey),
  ...lifetimeFrom(NOW - 60_000),
  attestationCertificateSerialNumbers: ['1', 'abc123'],
}

type RequestCase = {
  description: string
  server?: string
  key?: AttestedKeyRecord | null
  /** What the client signs; the request is sent the same unless `sent` says otherwise. */
  signed?: Partial<RequestToSign>
  sent?: { method?: string; target?: string; body?: Uint8Array }
  assertion?: Uint8Array
  /** Added to the signature headers; `null` leaves one out. */
  headers?: Record<string, string | null>
  response: HttpVector['response']
  referenceError?: string
}

function requestToSign(signed: Partial<RequestToSign> = {}): Required<RequestToSign> {
  return { method: 'GET', path: '/api/hello', body: NO_BODY, bucket: BUCKET, ...signed }
}

function signFor(key: AttestedKeyRecord, request: RequestToSign): Uint8Array {
  if (key.platform === PLATFORM_PLAY_INTEGRITY) {
    return signPlayIntegrityRequest({ ...request, privateKey: androidKeys.privateKey })
  }
  const { privateKey } = iosKeys
  return signAppAttestRequest({ ...request, privateKey, appId: APP_ID }).assertion
}

function presentHeaders(headers: Record<string, string | null>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).filter((entry): entry is [string, string] => entry[1] !== null),
  )
}

function vectorOf(testCase: RequestCase): HttpVector {
  const key = testCase.key ?? iosKey
  const signed = requestToSign(testCase.signed)
  const assertion = testCase.assertion ?? signFor(key, signed)
  return {
    description: testCase.description,
    server: testCase.server ?? 'main',
    now: NOW,
    storedChallenges: [],
    storedKeys: testCase.key === null ? [] : [key],
    request: {
      method: testCase.sent?.method ?? signed.method,
      target: testCase.sent?.target ?? signed.path,
      headers: presentHeaders({
        [HTTP_HEADER_KEY_ID]: key.keyId,
        [HTTP_HEADER_ASSERTION]: toBase64url(assertion),
        ...testCase.headers,
      }),
      bodyBase64: Buffer.from(testCase.sent?.body ?? signed.body).toString('base64'),
    },
    response: testCase.response,
    referenceError: testCase.referenceError,
  }
}

function headerCases(): RequestCase[] {
  const unpaddedKeyId = iosKey.keyId.slice(0, -1)
  const malformedKeyId = {
    response: MALFORMED,
    referenceError: 'Key id is not canonical base64 of 32 bytes',
  }
  return [
    {
      description: 'Headers: no keyId',
      headers: { [HTTP_HEADER_KEY_ID]: null },
      response: unauthorized(),
    },
    {
      description: 'Headers: an empty keyId',
      headers: { [HTTP_HEADER_KEY_ID]: '' },
      response: unauthorized(),
    },
    {
      description: 'Headers: no assertion',
      headers: { [HTTP_HEADER_ASSERTION]: null },
      response: unauthorized(),
    },
    {
      description: 'Headers: an assertion that is not base64url',
      headers: { [HTTP_HEADER_ASSERTION]: 'AA==' },
      response: MALFORMED,
    },
    {
      description: 'Headers: a keyId without its padding',
      headers: { [HTTP_HEADER_KEY_ID]: unpaddedKeyId },
      ...malformedKeyId,
    },
    {
      description: 'Headers: a keyId whose unused trailing bits are set',
      headers: { [HTTP_HEADER_KEY_ID]: `${'A'.repeat(42)}B=` },
      ...malformedKeyId,
    },
  ]
}

function keyCases(): RequestCase[] {
  const unknownKey = unauthorized('unknown_key')
  return [
    {
      description: 'Key: never registered',
      key: null,
      response: unknownKey,
      referenceError: 'Unknown keyId',
    },
    {
      description: 'Key: never registered, with a body the server could not decode',
      key: null,
      signed: { method: 'POST', body: HELLO },
      headers: { 'Content-Encoding': 'br' },
      response: unknownKey,
      referenceError: 'Unknown keyId',
    },
    {
      description: 'Key: one millisecond before it reaches the maximum age',
      key: { ...iosKey, ...lifetimeFrom(NOW - KEY_AGE_SECONDS * 1000 + 1) },
      response: ACCEPTED,
    },
    {
      description: 'Key: at the maximum age',
      key: { ...iosKey, ...lifetimeFrom(NOW - KEY_AGE_SECONDS * 1000) },
      response: unknownKey,
      referenceError: 'Key reached maxKeyAgeSeconds',
    },
    {
      description: 'Key: registered by another app',
      key: { ...iosKey, appId: 'ABCDE12345.com.other.app' },
      response: unknownKey,
      referenceError: 'Key was registered by another app',
    },
    {
      description: 'Key: one of its certificates has been revoked since',
      key: { ...androidKey, attestationCertificateSerialNumbers: ['1', REVOKED_SERIAL_NUMBER] },
      response: unknownKey,
      referenceError: 'Key attestation chain contains a revoked certificate',
    },
    {
      description: 'Key: its platform is no longer enabled',
      server: 'iosOnly',
      key: androidKey,
      response: MALFORMED,
      referenceError: 'Platform play-integrity is not configured',
    },
  ]
}

function acceptedTarget(target: string, signedPath = target): RequestCase {
  return {
    description: `Target: ${target}`,
    signed: { path: signedPath },
    sent: { target },
    response: ACCEPTED,
  }
}

function refusedTarget(target: string): RequestCase {
  return {
    description: `Target: ${target}, which the server must not guess at`,
    sent: { target },
    response: MALFORMED,
  }
}

function targetCases(): RequestCase[] {
  return [
    acceptedTarget('/api/hello?q=a+b&q=%20&empty='),
    acceptedTarget('/api//hello/'),
    acceptedTarget('/a/../b'),
    acceptedTarget('/a/%2e%2e/b'),
    acceptedTarget('/a%2Fb'),
    acceptedTarget('/api/hello?'),
    acceptedTarget('http://api.example.com/api/hello?x=1', '/api/hello?x=1'),
    acceptedTarget('https://api.example.com:8443/a%2Fb', '/a%2Fb'),
    acceptedTarget('http://[::1]:80/api/hello', '/api/hello'),
    acceptedTarget('http://api.example.com', '/'),
    acceptedTarget('http://api.example.com?x=1', '/?x=1'),
    refusedTarget('ftp://api.example.com/api/hello'),
    refusedTarget('http://user@api.example.com/api/hello'),
    refusedTarget('http://api.example.com:/api/hello'),
    {
      description: 'Target: a path signed decoded but sent percent-encoded',
      signed: { path: '/a/b' },
      sent: { target: '/a%2Fb' },
      response: unauthorized('invalid_signature'),
      referenceError: 'Assertion signature does not match any recent time bucket',
    },
  ]
}

function bodyCases(): RequestCase[] {
  function sentAs(
    description: string,
    body: Uint8Array,
    contentEncoding: string,
    response: HttpVector['response'] = ACCEPTED,
  ): RequestCase {
    return {
      description: `Body: ${description}`,
      signed: { method: 'POST', body: HELLO },
      sent: { body },
      headers: { 'Content-Encoding': contentEncoding },
      response,
    }
  }
  const unsupported = { status: 415 }
  const tooLarge = { status: 413 }
  return [
    {
      description: 'Body: a plain body',
      signed: { method: 'POST', body: HELLO },
      response: ACCEPTED,
    },
    {
      description: 'Body: changed after signing',
      signed: { method: 'POST', body: HELLO },
      sent: { body: Buffer.from('{"hello":"w0rld"}') },
      response: unauthorized('invalid_signature'),
      referenceError: 'Assertion signature does not match any recent time bucket',
    },
    {
      description: 'Body: exactly at the limit',
      signed: { method: 'POST', body: Buffer.alloc(MAX_BODY_BYTES, 'a') },
      response: ACCEPTED,
    },
    {
      description: 'Body: one byte over the limit',
      signed: { method: 'POST', body: Buffer.alloc(MAX_BODY_BYTES + 1, 'a') },
      response: tooLarge,
    },
    {
      description: 'Body: over the limit once decompressed',
      signed: { method: 'POST', body: Buffer.alloc(MAX_BODY_BYTES + 1, 'a') },
      sent: { body: gzipSync(Buffer.alloc(MAX_BODY_BYTES + 1, 'a')) },
      headers: { 'Content-Encoding': 'gzip' },
      response: tooLarge,
    },
    sentAs('identity', HELLO, 'identity'),
    sentAs('gzip', gzipSync(HELLO), 'gzip'),
    sentAs('GZIP in capitals', gzipSync(HELLO), 'GZIP'),
    sentAs('deflate', deflateSync(HELLO), 'deflate'),
    sentAs(
      'gzip in two members',
      Buffer.concat([gzipSync(HELLO.subarray(0, 5)), gzipSync(HELLO.subarray(5))]),
      'gzip',
    ),
    {
      description: 'Body: announced as gzip but empty',
      signed: { method: 'POST' },
      headers: { 'Content-Encoding': 'gzip' },
      response: ACCEPTED,
    },
    sentAs('deflate without its zlib header', deflateRawSync(HELLO), 'deflate', MALFORMED),
    sentAs('announced as gzip but plain', HELLO, 'gzip', MALFORMED),
    sentAs('gzip cut short', gzipSync(HELLO).subarray(0, -4), 'gzip', MALFORMED),
    sentAs(
      'gzip followed by other bytes',
      Buffer.concat([gzipSync(HELLO), Buffer.from('extra')]),
      'gzip',
      MALFORMED,
    ),
    sentAs(
      'deflate followed by other bytes',
      Buffer.concat([deflateSync(HELLO), Buffer.from('extra')]),
      'deflate',
      MALFORMED,
    ),
    sentAs('brotli', brotliCompressSync(HELLO), 'br', unsupported),
    sentAs('a list of codings', gzipSync(HELLO), 'gzip, identity', unsupported),
    sentAs('an empty Content-Encoding', HELLO, '', unsupported),
  ]
}

function signatureCases(): RequestCase[] {
  const invalid = {
    response: unauthorized('invalid_signature'),
    referenceError: 'Assertion signature does not match any recent time bucket',
  }
  const buckets: [string, number, boolean][] = [
    ['the previous bucket', -30, true],
    ['the next bucket', 30, true],
    ['two buckets before', -60, false],
    ['two buckets ahead', 60, false],
  ]
  const bucketCases = [iosKey, androidKey].flatMap((key) =>
    buckets.map(([name, offset, isAccepted]): RequestCase => {
      return {
        description: `Signature: ${key.platform}, signed in ${name}`,
        key,
        signed: { bucket: BUCKET + offset },
        response: isAccepted ? ACCEPTED : invalid.response,
        referenceError: isAccepted ? undefined : invalid.referenceError,
      }
    }),
  )
  const clientDataHashSignature = signPlayIntegrityRequest({
    ...requestToSign(),
    privateKey: iosKeys.privateKey,
  })
  const androidDer = signFor(androidKey, requestToSign())
  return [
    { description: 'Signature: iOS', response: ACCEPTED },
    { description: 'Signature: Android', key: androidKey, response: ACCEPTED },
    ...bucketCases,
    {
      description: 'Signature: Android, sent with another method',
      key: androidKey,
      sent: { method: 'DELETE' },
      ...invalid,
    },
    {
      description: 'Signature: Android, last byte changed',
      key: androidKey,
      assertion: flipLastByte(androidDer),
      ...invalid,
    },
    {
      description: 'Signature: Android, as raw r ‖ s instead of DER',
      key: androidKey,
      assertion: sign('sha256', clientDataHashOf(requestToSign()), {
        key: androidKeys.privateKey,
        dsaEncoding: 'ieee-p1363',
      }),
      ...invalid,
    },
    {
      description: 'Signature: an Android-style signature under an iOS key',
      assertion: clientDataHashSignature,
      response: unauthorized('invalid_signature'),
      referenceError: 'Extra data in input',
    },
  ]
}

function refusedEnvelope(
  description: string,
  referenceError: string,
  assertion: Uint8Array,
): RequestCase {
  return {
    description: `Assertion: ${description}`,
    assertion,
    response: unauthorized('invalid_signature'),
    referenceError,
  }
}

function appAttestEnvelopeCases(): RequestCase[] {
  const signed = signAppAttestRequest({
    ...requestToSign(),
    privateKey: iosKeys.privateKey,
    appId: APP_ID,
    extensions: IOS_27_AUTHENTICATOR_EXTENSIONS,
  })

  return [
    {
      description: 'Assertion: authenticatorData with the iOS 27 extensions',
      assertion: signed.assertion,
      response: ACCEPTED,
    },
    refusedEnvelope(
      'the iOS 27 extensions removed',
      'Assertion signature does not match any recent time bucket',
      encode({
        authenticatorData: signed.authenticatorData.subarray(0, 37),
        signature: signed.signature,
      }),
    ),
    refusedEnvelope(
      'made by another app',
      'App Attest rpIdHash does not match the configured App ID',
      signAppAttestRequest({
        ...requestToSign(),
        privateKey: iosKeys.privateKey,
        appId: 'ABCDE12345.com.other.app',
      }).assertion,
    ),
    ...malformedEncodingsOf(
      'assertion',
      { signature: signed.signature },
      { name: 'authenticatorData', bytes: signed.authenticatorData },
    ).map(({ flaw, referenceError, bytes }) => refusedEnvelope(flaw, referenceError, bytes)),
  ]
}

function debugTokenCases(): RequestCase[] {
  const withoutSignature = { [HTTP_HEADER_KEY_ID]: null, [HTTP_HEADER_ASSERTION]: null }
  return [
    {
      description: 'Debug token: the right one',
      server: 'debug',
      key: null,
      headers: { ...withoutSignature, [HTTP_HEADER_DEBUG_TOKEN]: DEBUG_TOKEN },
      response: ACCEPTED,
    },
    {
      description: 'Debug token: a wrong one, even with a valid signature',
      server: 'debug',
      headers: { [HTTP_HEADER_DEBUG_TOKEN]: `${DEBUG_TOKEN}x` },
      response: unauthorized('invalid_signature'),
      referenceError: 'Debug token does not match',
    },
    {
      description: 'Debug token: an empty one, with a valid signature',
      server: 'debug',
      headers: { [HTTP_HEADER_DEBUG_TOKEN]: '' },
      response: ACCEPTED,
    },
    {
      description: 'Debug token: sent to a server that has none',
      key: null,
      headers: { ...withoutSignature, [HTTP_HEADER_DEBUG_TOKEN]: DEBUG_TOKEN },
      response: unauthorized(),
    },
  ]
}

function capturedAssertionVector(): HttpVector {
  return {
    description: 'Signature: a real iPhone 16 on iOS 27',
    server: 'iosDevice',
    now: IOS_27_ASSERTION.verifiedAt,
    storedChallenges: [],
    storedKeys: [
      {
        keyId: IOS_27_DEVICE.keyId,
        platform: PLATFORM_APP_ATTEST,
        appId: IOS_27_DEVICE.appId,
        environment: 'development',
        publicKey: spkiOf(IOS_27_DEVICE.publicKey),
        ...lifetimeFrom(IOS_27_ASSERTION.verifiedAt - 1000),
      },
    ],
    request: {
      method: IOS_27_ASSERTION.method,
      target: IOS_27_ASSERTION.path,
      headers: {
        [HTTP_HEADER_KEY_ID]: IOS_27_DEVICE.keyId,
        [HTTP_HEADER_ASSERTION]: toBase64url(IOS_27_ASSERTION.assertion),
      },
      bodyBase64: toBase64(IOS_27_ASSERTION.body),
    },
    response: ACCEPTED,
  }
}

function servers(): Record<string, VectorServer> {
  const keys = createPlayIntegrityKeys()
  const limits = { maxKeyAgeSeconds: KEY_AGE_SECONDS, maxBodyBytes: MAX_BODY_BYTES }
  const appAttest = { appId: APP_ID }
  return {
    main: {
      appAttest,
      playIntegrity: {
        packageName: PACKAGE_NAME,
        decryptionKey: keys.decryptionKey,
        verificationKey: keys.verificationKey,
        trustedRoots: [createKeyAttestationRoot().certificate.toString()],
        revokedSerialNumbers: [REVOKED_SERIAL_NUMBER],
      },
      ...limits,
    },
    iosOnly: { appAttest, ...limits },
    iosDevice: { appAttest: { appId: IOS_27_DEVICE.appId, environment: 'development' }, ...limits },
    debug: {
      appAttest: { appId: APP_ID, environment: 'development' },
      debugToken: DEBUG_TOKEN,
      ...limits,
    },
  }
}

export function protectedRequestVectors(): HttpVectorFile {
  const cases = [
    ...headerCases(),
    ...keyCases(),
    ...targetCases(),
    ...bodyCases(),
    ...signatureCases(),
    ...appAttestEnvelopeCases(),
    ...debugTokenCases(),
  ]
  return { servers: servers(), vectors: [...cases.map(vectorOf), capturedAssertionVector()] }
}
