import { type AttestedKeyRecord, type IssuedChallenge, SOLVE_PATH } from '@peage/express'
import {
  formatAuthenticateHeader,
  PLATFORM_APP_ATTEST,
  PLATFORM_PLAY_INTEGRITY,
  type Platform,
  toBase64,
  toBase64url,
} from '@peage/protocol'
import {
  APPLE_APP_ATTEST_ROOT,
  createKeyAttestationRoot,
  createPlayIntegrityKeys,
  encryptPlayIntegrityVerdict,
  expiredCopyOf,
  extendKeyAttestationChain,
  flipLastByte,
  IOS_27_ATTESTATION,
  IOS_27_DEVICE,
  issueKeyAttestationChain,
  type KeyAttestationChainParams,
  type KeyDescriptionParams,
  keyIdFor,
  newDeviceKey,
  PIXEL_3A_KEY_ATTESTATION,
  PIXEL_9A_KEY_ATTESTATION,
  playIntegrityNonce,
  playIntegrityVerdict,
  type PlayIntegrityVerdictParams,
  type PlayIntegrityVerdictPayload,
  SecurityLevel,
  sha256,
  signPlayIntegrityVerdict,
  VerifiedBootState,
} from '@peage/tests'
import { decode, encode } from 'cbor2'
import { generateKeyPairSync, type KeyObject, X509Certificate } from 'node:crypto'

import type { HttpVector, HttpVectorFile, VectorServer } from './types.ts'

import { spkiOf } from './keys.ts'
import { malformedEncodingsOf } from './malformedCbor.ts'

const MINUTE_MS = 60 * 1000
const KEY_AGE_SECONDS = 30 * 24 * 60 * 60
const ANDROID_NOW = Date.parse('2026-12-01T12:00:00Z')
const PACKAGE_NAME = 'dev.peage.vectors'
const CHALLENGE = toBase64url(sha256('Péage vector challenge'))
const OTHER_CHALLENGE = toBase64url(sha256('Péage other vector challenge'))
/** Of the React Native template's debug.keystore, which signed the app on the captured Pixels. */
const CAPTURED_APP_SIGNING_DIGEST = Buffer.from(
  'fac61745dc0903786fb9ede62a962b399f7348f0bb6f899b8332667591033b9c',
  'hex',
)

/** For requests refused before the server reads the proof. */
const NOT_A_PROOF = Buffer.from('not a proof')

type SolveBody = { platform: string; challenge: string; keyId: string; proof: string }

type RegistrationCase = {
  description: string
  server: string
  now: number
  solve: SolveBody
  /** Replaces the JSON of `solve`. */
  rawBody?: string
  headers?: Record<string, string>
  storedChallenges?: IssuedChallenge[]
  storedKeys?: AttestedKeyRecord[]
  registeredKey?: AttestedKeyRecord
  response?: HttpVector['response']
  referenceError?: string
}

const ACCEPTED = { status: 204 }
const MALFORMED = { status: 400 }
const INVALID_ATTESTATION = {
  status: 401,
  wwwAuthenticate: formatAuthenticateHeader('invalid_attestation'),
}
const UNKNOWN_CHALLENGE = {
  status: 401,
  wwwAuthenticate: formatAuthenticateHeader('unknown_challenge'),
}

function outstandingChallenge(value: string, platform: Platform, now: number): IssuedChallenge {
  return { value, platform, expiresAt: now + 5 * MINUTE_MS }
}

function vectorOf(testCase: RegistrationCase): HttpVector {
  const { solve, now } = testCase
  const platform =
    solve.platform === PLATFORM_APP_ATTEST ? PLATFORM_APP_ATTEST : PLATFORM_PLAY_INTEGRITY
  return {
    description: testCase.description,
    server: testCase.server,
    now,
    storedChallenges: testCase.storedChallenges ?? [
      outstandingChallenge(solve.challenge, platform, now),
    ],
    storedKeys: testCase.storedKeys ?? [],
    request: {
      method: 'POST',
      target: SOLVE_PATH,
      headers: { 'Content-Type': 'application/json', ...testCase.headers },
      body: testCase.rawBody ?? JSON.stringify(solve),
    },
    response: testCase.response ?? INVALID_ATTESTATION,
    registeredKey: testCase.registeredKey,
    referenceError: testCase.referenceError,
  }
}

function serialNumberOf(certificate: X509Certificate): string {
  return BigInt(`0x${certificate.serialNumber}`).toString(16)
}

type AppAttestProof = {
  fmt: string
  attStmt: { x5c: Uint8Array[]; receipt: Uint8Array }
  authData: Uint8Array
}

function appAttestCases(): RegistrationCase[] {
  const now = IOS_27_ATTESTATION.verifiedAt
  const captured = decode<AppAttestProof>(IOS_27_ATTESTATION.proof)
  const solve: SolveBody = {
    platform: PLATFORM_APP_ATTEST,
    challenge: IOS_27_ATTESTATION.challenge,
    keyId: IOS_27_DEVICE.keyId,
    proof: toBase64url(IOS_27_ATTESTATION.proof),
  }
  const genuine: RegistrationCase = {
    description: 'App Attest: a real iPhone 16 on iOS 27',
    server: 'iosDevelopment',
    now,
    solve,
  }
  const registeredKey: AttestedKeyRecord = {
    keyId: IOS_27_DEVICE.keyId,
    platform: PLATFORM_APP_ATTEST,
    appId: IOS_27_DEVICE.appId,
    environment: 'development',
    publicKey: spkiOf(IOS_27_DEVICE.publicKey),
    attestedAt: now,
    expiresAt: now + KEY_AGE_SECONDS * 1000,
  }

  function reencoded(
    description: string,
    referenceError: string,
    proof: Uint8Array,
  ): RegistrationCase {
    return {
      ...genuine,
      description: `App Attest: the real proof ${description}`,
      solve: { ...solve, proof: toBase64url(proof) },
      referenceError,
    }
  }

  const [leaf, intermediate] = captured.attStmt.x5c
  const withCertificates = (x5c: unknown[]) =>
    encode({ ...captured, attStmt: { ...captured.attStmt, x5c } })

  return [
    { ...genuine, response: ACCEPTED, registeredKey },
    {
      ...reencoded('with an extra text key', '', encode({ ...captured, extra: 1 })),
      response: ACCEPTED,
      registeredKey,
      referenceError: undefined,
    },
    {
      ...genuine,
      description: 'App Attest: a key already registered on iOS is replaced',
      storedKeys: [
        {
          ...registeredKey,
          attestedAt: now - MINUTE_MS,
          expiresAt: now - MINUTE_MS + KEY_AGE_SECONDS * 1000,
        },
      ],
      response: ACCEPTED,
      registeredKey,
    },
    {
      ...genuine,
      description: 'App Attest: a key already registered on Android',
      storedKeys: [
        {
          ...registeredKey,
          platform: PLATFORM_PLAY_INTEGRITY,
          attestationCertificateSerialNumbers: ['1'],
        },
      ],
      referenceError: 'Key is already registered for another platform',
    },
    {
      ...genuine,
      description: 'App Attest: a proof made for another challenge',
      solve: { ...solve, challenge: OTHER_CHALLENGE },
      referenceError: 'App Attest nonce does not bind the issued challenge',
    },
    {
      ...genuine,
      description: 'App Attest: the keyId of another key',
      solve: { ...solve, keyId: toBase64(sha256('another key')) },
      referenceError: 'Key id does not match the attested public key',
    },
    {
      ...genuine,
      description: 'App Attest: a development proof on a production server',
      server: 'iosProduction',
      referenceError: 'App Attest authData carries an unexpected environment AAGUID',
    },
    {
      ...genuine,
      description: 'App Attest: a proof made by another app',
      server: 'iosOtherApp',
      referenceError: 'App Attest rpIdHash does not match the configured App ID',
    },
    {
      ...genuine,
      description: 'App Attest: a leaf certificate past its end date',
      now: now + 30 * 24 * 60 * MINUTE_MS,
      referenceError: 'Certificate has expired',
    },
    {
      ...genuine,
      description: 'App Attest: a leaf certificate long before its start date',
      now: now - 30 * 24 * 60 * MINUTE_MS,
      referenceError: 'Certificate is not valid yet',
    },
    reencoded(
      'with the certificates swapped',
      'Leaf certificate must not be a CA',
      withCertificates([intermediate, leaf]),
    ),
    reencoded(
      'with the intermediate certificate missing',
      'App Attest proof x5c must hold',
      withCertificates([leaf]),
    ),
    reencoded(
      'with Apple’s root as a third certificate',
      'App Attest proof x5c must hold',
      withCertificates([leaf, intermediate, new Uint8Array(APPLE_APP_ATTEST_ROOT.raw)]),
    ),
    reencoded(
      'with another fmt',
      'App Attest proof fmt is not apple-appattest',
      encode({ ...captured, fmt: 'none' }),
    ),
    reencoded(
      'with the last byte of authData changed',
      'App Attest nonce does not bind the issued challenge',
      encode({ ...captured, authData: flipLastByte(captured.authData) }),
    ),
    ...malformedEncodingsOf(
      'proof',
      { fmt: captured.fmt, attStmt: captured.attStmt },
      { name: 'authData', bytes: captured.authData },
    ).map(({ flaw, referenceError, bytes }) => reencoded(`with ${flaw}`, referenceError, bytes)),
  ]
}

function requestShapeCases(): RegistrationCase[] {
  const now = IOS_27_ATTESTATION.verifiedAt
  const solve: SolveBody = {
    platform: PLATFORM_APP_ATTEST,
    challenge: IOS_27_ATTESTATION.challenge,
    keyId: IOS_27_DEVICE.keyId,
    proof: toBase64url(NOT_A_PROOF),
  }
  const { keyId, ...withoutKeyId } = solve
  const genuine = { server: 'iosDevelopment', now, solve }
  const malformed = { ...genuine, response: MALFORMED }
  const challenge = outstandingChallenge(solve.challenge, PLATFORM_APP_ATTEST, now)
  return [
    { ...malformed, description: 'Request: not JSON', rawBody: 'not json' },
    { ...malformed, description: 'Request: a JSON array', rawBody: JSON.stringify([solve]) },
    {
      ...malformed,
      description: 'Request: valid JSON followed by more text',
      rawBody: `${JSON.stringify(solve)}x`,
    },
    {
      ...malformed,
      description: 'Request: no keyId',
      rawBody: JSON.stringify(withoutKeyId),
    },
    {
      ...malformed,
      description: 'Request: keyId spelled KeyID, since field names are case-sensitive',
      rawBody: JSON.stringify({ ...withoutKeyId, KeyID: keyId }),
    },
    {
      ...malformed,
      description: 'Request: a keyId that is a number',
      rawBody: JSON.stringify({ ...solve, keyId: 1 }),
    },
    {
      ...malformed,
      description: 'Request: a keyId without its padding',
      solve: { ...solve, keyId: keyId.slice(0, -1) },
      referenceError: 'Key id is not canonical base64 of 32 bytes',
    },
    {
      ...malformed,
      description: 'Request: a challenge of 42 characters',
      solve: { ...solve, challenge: solve.challenge.slice(0, -1) },
      storedChallenges: [challenge],
      referenceError: 'Challenge is not 32 bytes of unpadded base64url',
    },
    {
      ...malformed,
      description: 'Request: a proof in standard base64',
      solve: { ...solve, proof: toBase64(NOT_A_PROOF) },
    },
    {
      ...malformed,
      description: 'Request: an unknown platform',
      solve: { ...solve, platform: 'windows' },
      storedChallenges: [challenge],
    },
    {
      ...malformed,
      description: 'Request: a platform the server does not enable',
      server: 'android',
      referenceError: 'Platform app-attest is not configured',
    },
    {
      ...genuine,
      description: 'Request: a compressed body',
      headers: { 'Content-Encoding': 'gzip' },
      response: { status: 415 },
    },
    {
      ...genuine,
      description: 'Challenge: never issued',
      storedChallenges: [],
      response: UNKNOWN_CHALLENGE,
      referenceError: 'Unknown, used or expired challenge',
    },
    {
      ...genuine,
      description: 'Challenge: expired this very millisecond',
      storedChallenges: [{ ...challenge, expiresAt: now }],
      response: UNKNOWN_CHALLENGE,
      referenceError: 'Unknown, used or expired challenge',
    },
    {
      ...genuine,
      description: 'Challenge: issued for the other platform',
      server: 'iosDevelopmentAndAndroid',
      storedChallenges: [{ ...challenge, platform: PLATFORM_PLAY_INTEGRITY }],
      response: UNKNOWN_CHALLENGE,
      referenceError: 'Unknown, used or expired challenge',
    },
  ]
}

type AndroidOverrides = {
  chain?: Partial<Omit<KeyAttestationChainParams, 'keyDescription' | 'publicKey'>>
  keyDescription?: Partial<KeyDescriptionParams> | null
  editChain?: (chain: string[]) => string[]
  verdict?: Partial<PlayIntegrityVerdictParams>
  editVerdict?: (verdict: PlayIntegrityVerdictPayload) => unknown
  editJws?: (jws: string) => string
  editToken?: (parts: string[]) => string[]
  jweHeader?: object
  jwsHeader?: object
  editProof?: (json: string) => string
}

function androidFixtures() {
  const keys = createPlayIntegrityKeys()
  const root = createKeyAttestationRoot()
  const otherRoot = createKeyAttestationRoot()
  const deviceKey = newDeviceKey()
  const attested = { attestationChallenge: sha256(CHALLENGE), packageName: PACKAGE_NAME }

  /** A chain for `deviceKey` whose leaf was signed by the attested key of another chain. */
  function extendedChainOf(
    params: Omit<KeyAttestationChainParams, 'root' | 'publicKey' | 'keyDescription'>,
    keyDescription: KeyDescriptionParams | null = attested,
  ): string[] {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
    return extendKeyAttestationChain({
      chain: issueKeyAttestationChain({ root, publicKey, keyDescription, ...params }),
      previousLeafKey: privateKey,
      publicKey: deviceKey,
      keyDescription: attested,
    })
  }

  function chainOf(overrides: AndroidOverrides): string[] {
    const chain = issueKeyAttestationChain({
      root,
      publicKey: deviceKey,
      keyDescription:
        overrides.keyDescription === null ? null : { ...attested, ...overrides.keyDescription },
      ...overrides.chain,
    })
    return overrides.editChain?.(chain) ?? chain
  }

  function tokenOf(
    params: PlayIntegrityVerdictParams,
    overrides: AndroidOverrides,
    signingKeys = keys,
  ): string {
    const verdict = playIntegrityVerdict({ timestampMillis: ANDROID_NOW, ...params })
    const payload = overrides.editVerdict?.(verdict) ?? verdict
    const jws = signPlayIntegrityVerdict(payload, signingKeys, overrides.jwsHeader)
    const token = encryptPlayIntegrityVerdict(
      overrides.editJws?.(jws) ?? jws,
      keys,
      overrides.jweHeader,
    )
    return overrides.editToken?.(token.split('.')).join('.') ?? token
  }

  function solveOf(overrides: AndroidOverrides, chain = chainOf(overrides)): SolveBody {
    const integrityToken = tokenOf(
      {
        packageName: PACKAGE_NAME,
        nonce: playIntegrityNonce(CHALLENGE, deviceKey),
        ...overrides.verdict,
      },
      overrides,
    )
    const json = JSON.stringify({ integrityToken, certificateChain: chain })
    return {
      platform: PLATFORM_PLAY_INTEGRITY,
      challenge: CHALLENGE,
      keyId: keyIdFor(deviceKey),
      proof: toBase64url(Buffer.from(overrides.editProof?.(json) ?? json)),
    }
  }

  const revokedChain = chainOf({})

  return {
    keys,
    root,
    otherRoot,
    deviceKey,
    revokedChain,
    extendedChainOf,
    chainOf,
    tokenOf,
    solveOf,
  }
}

function replaceTokenPart(index: number, value: Uint8Array): (parts: string[]) => string[] {
  return (parts) => parts.with(index, toBase64url(value))
}

type AndroidFixtures = ReturnType<typeof androidFixtures>

function certificateAt(chain: string[], index: number): X509Certificate {
  return new X509Certificate(Buffer.from(chain.at(index) ?? '', 'base64'))
}

function androidServers(fixtures: AndroidFixtures): Record<string, VectorServer> {
  const base = {
    packageName: PACKAGE_NAME,
    decryptionKey: fixtures.keys.decryptionKey,
    verificationKey: fixtures.keys.verificationKey,
    trustedRoots: [fixtures.root.certificate.toString()],
    revokedSerialNumbers: [serialNumberOf(certificateAt(fixtures.revokedChain, 1))],
  }
  const { trustedRoots: _testRoots, ...withGoogleRoots } = base
  return {
    android: { playIntegrity: base },
    androidUnrecognizedApps: { playIntegrity: { ...base, allowUnrecognizedApps: true } },
    androidGoogleRoots: {
      playIntegrity: {
        ...withGoogleRoots,
        packageName: PIXEL_3A_KEY_ATTESTATION.packageName,
        revokedSerialNumbers: [],
      },
    },
  }
}

function androidRecordOf(params: {
  publicKey: KeyObject
  chain: string[]
  now: number
  environment?: 'production' | 'development'
  packageName?: string
  trustedRootSerialNumber?: string
}): AttestedKeyRecord {
  const serialNumbers = params.chain.map((_der, index) =>
    serialNumberOf(certificateAt(params.chain, index)),
  )
  const { trustedRootSerialNumber } = params
  return {
    keyId: keyIdFor(params.publicKey),
    platform: PLATFORM_PLAY_INTEGRITY,
    appId: params.packageName ?? PACKAGE_NAME,
    environment: params.environment ?? 'production',
    publicKey: spkiOf(params.publicKey),
    attestedAt: params.now,
    expiresAt: params.now + KEY_AGE_SECONDS * 1000,
    attestationCertificateSerialNumbers:
      trustedRootSerialNumber === undefined
        ? serialNumbers
        : [...serialNumbers.slice(0, -1), trustedRootSerialNumber],
  }
}

/** Real Keystore chains, which use Google's roots, with a verdict signed by the test keys. */
function capturedChainCases(fixtures: AndroidFixtures): RegistrationCase[] {
  function caseOf(
    device: typeof PIXEL_3A_KEY_ATTESTATION,
    now: number,
    outcome: Pick<RegistrationCase, 'description' | 'referenceError'> & {
      trustedRootSerialNumber?: string
    },
  ): RegistrationCase {
    const { publicKey } = certificateAt(device.certificateChain, 0)
    const integrityToken = fixtures.tokenOf(
      {
        packageName: device.packageName,
        nonce: playIntegrityNonce(device.challenge, publicKey),
        timestampMillis: now,
        signingCertificateDigests: [CAPTURED_APP_SIGNING_DIGEST],
      },
      {},
    )
    const proof = JSON.stringify({ integrityToken, certificateChain: device.certificateChain })
    const isAccepted = outcome.referenceError === undefined
    return {
      description: `Play Integrity: ${outcome.description}`,
      referenceError: outcome.referenceError,
      server: 'androidGoogleRoots',
      now,
      solve: {
        platform: PLATFORM_PLAY_INTEGRITY,
        challenge: device.challenge,
        keyId: device.keyId,
        proof: toBase64url(Buffer.from(proof)),
      },
      response: isAccepted ? ACCEPTED : INVALID_ATTESTATION,
      registeredKey: isAccepted
        ? androidRecordOf({
            publicKey,
            now,
            chain: device.certificateChain,
            packageName: device.packageName,
            trustedRootSerialNumber: outcome.trustedRootSerialNumber,
          })
        : undefined,
    }
  }

  /** Of the root now published by Google, not of the expired copy the Pixel 3a sends. */
  const rsaRootSerialNumber = 'f1c172a699eaf51d'
  return [
    caseOf(PIXEL_3A_KEY_ATTESTATION, PIXEL_3A_KEY_ATTESTATION.verifiedAt, {
      description: 'a real Pixel 3a chain, which ends in an expired copy of the RSA root',
      trustedRootSerialNumber: rsaRootSerialNumber,
    }),
    caseOf(PIXEL_3A_KEY_ATTESTATION, Date.parse('2030-01-01T00:00:00Z'), {
      description: 'a real Pixel 3a chain after its factory certificates expired',
      trustedRootSerialNumber: rsaRootSerialNumber,
    }),
    caseOf(PIXEL_9A_KEY_ATTESTATION, PIXEL_9A_KEY_ATTESTATION.verifiedAt, {
      description: 'a real Pixel 9a chain, remotely provisioned under the P-384 root',
    }),
    caseOf(PIXEL_9A_KEY_ATTESTATION, Date.parse('2026-12-01T00:00:00Z'), {
      description: 'a real Pixel 9a chain after its short-lived certificates expired',
      referenceError: 'Certificate has expired',
    }),
  ]
}

function acceptedAndroidCases(fixtures: AndroidFixtures): RegistrationCase[] {
  const { root, deviceKey } = fixtures

  function accepted(
    description: string,
    overrides: AndroidOverrides = {},
    outcome: { server?: string; environment?: 'development'; sendsRootCopy?: boolean } = {},
  ): RegistrationCase {
    const chain = fixtures.chainOf(overrides)
    return {
      description: `Play Integrity: ${description}`,
      server: outcome.server ?? 'android',
      now: ANDROID_NOW,
      solve: fixtures.solveOf(overrides, chain),
      response: ACCEPTED,
      registeredKey: androidRecordOf({
        publicKey: deviceKey,
        chain,
        now: ANDROID_NOW,
        environment: outcome.environment,
        trustedRootSerialNumber: serialNumberOf(root.certificate),
      }),
    }
  }

  return [
    accepted('a genuine registration'),
    accepted('a StrongBox key', {
      keyDescription: {
        attestationSecurityLevel: SecurityLevel.strongBox,
        keySecurityLevel: SecurityLevel.strongBox,
      },
    }),
    accepted('deviceLocked encoded as 0x01, which is not DER', {
      keyDescription: { nonDerDeviceLocked: true },
    }),
    accepted('an expired leaf, whose dates the device sets', { chain: { leafExpired: true } }),
    accepted('an expired factory-provisioned intermediate', {
      chain: { intermediate: { factoryProvisioned: true, expired: true } },
    }),
    accepted('an attestation certificate that is not a CA, as on the Pixel 2', {
      chain: { intermediate: { factoryProvisioned: true, isAuthority: false } },
    }),
    accepted('an expired copy of the trusted root', {
      editChain: (chain) => [...chain.slice(0, -1), expiredCopyOf(root).raw.toString('base64')],
    }),
    accepted('a nonce with base64 padding', {
      verdict: { nonce: `${playIntegrityNonce(CHALLENGE, deviceKey)}=` },
    }),
    accepted('a verdict exactly ten minutes old', {
      verdict: { timestampMillis: ANDROID_NOW - 10 * MINUTE_MS },
    }),
    accepted('a verdict exactly five minutes in the future', {
      verdict: { timestampMillis: ANDROID_NOW + 5 * MINUTE_MS },
    }),
    accepted(
      'an unrecognized app on a server that allows them',
      { verdict: { appRecognitionVerdict: 'UNRECOGNIZED_VERSION' } },
      { server: 'androidUnrecognizedApps', environment: 'development' },
    ),
  ]
}

function refusedAndroidCases(fixtures: AndroidFixtures): RegistrationCase[] {
  const { deviceKey, keys, otherRoot, root } = fixtures

  function refused(
    description: string,
    referenceError: string,
    overrides: AndroidOverrides = {},
    server = 'android',
  ): RegistrationCase {
    return {
      description: `Play Integrity: ${description}`,
      server,
      now: ANDROID_NOW,
      solve: fixtures.solveOf(overrides),
      referenceError,
    }
  }

  const NOT_GENERATED = 'Key attestation does not show the key was generated in secure hardware'
  const NOT_LOCKED = 'Key attestation does not show a locked bootloader with verified boot'

  return [
    refused('a chain under an untrusted root', 'Key attestation chain does not end in', {
      chain: { root: otherRoot },
    }),
    refused(
      'an intermediate the trusted root did not sign',
      'Certificate is not signed by the next certificate',
      {
        chain: { root: otherRoot },
        editChain: (chain) => [...chain.slice(0, -1), root.certificate.raw.toString('base64')],
      },
    ),
    refused(
      'a leaf that names another issuer than the certificate that signed it',
      'Certificate is not signed by the next certificate',
      { chain: { leafNamesAnotherIssuer: true } },
    ),
    refused(
      'a certificate that is not a CA, above the one that issued the leaf',
      'Certificate is issued by a certificate that is not',
      {
        editChain: () =>
          fixtures.extendedChainOf(
            { intermediate: { isAuthority: false }, leafIsAuthority: true },
            null,
          ),
      },
    ),
    refused(
      'a leaf issued with the attested key of a genuine device',
      'Key attestation chain has a key description',
      { editChain: () => fixtures.extendedChainOf({}) },
    ),
    refused('a leaf that is a CA', 'Leaf certificate must not be a CA', {
      chain: { leafIsAuthority: true },
    }),
    refused('the trusted root twice', 'Key attestation chain repeats its root', {
      editChain: (chain) => [...chain, ...chain.slice(-1)],
    }),
    refused('an expired remotely provisioned intermediate', 'Certificate has expired', {
      chain: { intermediate: { expired: true } },
    }),
    refused('an intermediate that is not valid yet', 'Certificate is not valid yet', {
      chain: { intermediate: { notYetValid: true } },
    }),
    refused('a key description above the leaf', 'Key attestation chain has a key description', {
      chain: { intermediate: { withKeyDescription: true } },
    }),
    refused('a revoked intermediate', 'Key attestation chain contains a revoked certificate', {
      editChain: () => fixtures.revokedChain,
    }),
    refused('a negative serial number', 'Key attestation certificate has a negative serial', {
      chain: { intermediate: { serialNumber: Uint8Array.of(0x80, 0x01) } },
    }),
    refused('no key description', 'Key attestation certificate has no key description', {
      keyDescription: null,
    }),
    refused('an attestation made in software', 'Key attestation was not made in secure hardware', {
      keyDescription: { attestationSecurityLevel: SecurityLevel.software },
    }),
    refused('a key kept in software', 'Attested key is not in secure hardware', {
      keyDescription: { keySecurityLevel: SecurityLevel.software },
    }),
    refused('a key attested for another challenge', 'Key attestation challenge does not match', {
      keyDescription: { attestationChallenge: sha256(OTHER_CHALLENGE) },
    }),
    refused('an imported key', NOT_GENERATED, { keyDescription: { origin: 2 } }),
    refused('a key origin only software vouches for', NOT_GENERATED, {
      keyDescription: { hardwareOmitsOrigin: true, softwareEnforcedClaimsGenuine: true },
    }),
    refused('an unlocked bootloader', NOT_LOCKED, { keyDescription: { deviceLocked: false } }),
    refused('a self-signed boot image', NOT_LOCKED, {
      keyDescription: { verifiedBootState: VerifiedBootState.selfSigned },
    }),
    refused('a root of trust only software vouches for', NOT_LOCKED, {
      keyDescription: { hardwareOmitsRootOfTrust: true, softwareEnforcedClaimsGenuine: true },
    }),
    refused('a key generated by another package', 'Key attestation names a different package', {
      keyDescription: { packageName: 'com.other.app' },
    }),
    refused(
      'a package name in the hardware-enforced list',
      'Key attestation names a different package',
      { keyDescription: { applicationIdInHardwareOnly: true } },
    ),
    refused(
      'a key generated by a re-signed copy of the app',
      'Play Integrity verdict and key attestation name different signing certificates',
      { keyDescription: { signingCertificateDigests: [sha256('attacker')] } },
    ),
    {
      ...refused('the keyId of another key', 'Key id does not match the attested public key'),
      solve: { ...fixtures.solveOf({}), keyId: keyIdFor(newDeviceKey()) },
    },
    refused('a token of four parts', 'Play Integrity token is not a compact JWE', {
      editToken: (parts) => parts.slice(0, -1),
    }),
    refused(
      'a token whose encrypted key was changed',
      'Play Integrity token was not encrypted for the configured decryption key',
      { editToken: replaceTokenPart(1, new Uint8Array(40)) },
    ),
    refused(
      'a token whose protected header was written differently',
      'Play Integrity token failed authentication',
      { editToken: replaceTokenPart(0, Buffer.from('{"enc":"A256GCM","alg":"A256KW"}')) },
    ),
    refused(
      'a token whose authentication tag is cut to 12 bytes',
      'Play Integrity token has a malformed authentication tag',
      {
        editToken: (parts) =>
          parts.with(4, toBase64url(Buffer.from(parts[4] ?? '', 'base64url').subarray(0, 12))),
      },
    ),
    refused(
      'a token whose header names another algorithm',
      'Play Integrity token uses an unexpected JWE algorithm',
      { jweHeader: { alg: 'A128KW', enc: 'A256GCM' } },
    ),
    refused('a verdict with alg none', 'Play Integrity verdict uses an unexpected JWS algorithm', {
      jwsHeader: { alg: 'none' },
    }),
    refused('a verdict signed by another key', 'Play Integrity verdict signature is invalid', {
      editJws: (jws) => {
        const payload: unknown = JSON.parse(
          Buffer.from(jws.split('.')[1] ?? '', 'base64url').toString(),
        )
        return signPlayIntegrityVerdict(payload, {
          ...keys,
          signingKey: createPlayIntegrityKeys().signingKey,
        })
      },
    }),
    refused(
      'a verdict for another key',
      'Play Integrity nonce does not bind the issued challenge and key',
      { verdict: { nonce: playIntegrityNonce(CHALLENGE, newDeviceKey()) } },
    ),
    refused(
      'a verdict for another challenge',
      'Play Integrity nonce does not bind the issued challenge and key',
      { verdict: { nonce: playIntegrityNonce(OTHER_CHALLENGE, deviceKey) } },
    ),
    refused('a verdict one millisecond too old', 'Play Integrity verdict is too old', {
      verdict: { timestampMillis: ANDROID_NOW - 10 * MINUTE_MS - 1 },
    }),
    refused(
      'a verdict one millisecond too far in the future',
      'Play Integrity verdict is from the future',
      { verdict: { timestampMillis: ANDROID_NOW + 5 * MINUTE_MS + 1 } },
    ),
    refused(
      'a verdict requested by another package',
      'Play Integrity verdict was requested by a different package',
      {
        editVerdict: (verdict) => ({
          ...verdict,
          requestDetails: { ...verdict.requestDetails, requestPackageName: 'com.other.app' },
        }),
      },
    ),
    refused(
      'a verdict that names another package',
      'Play Integrity verdict names a different package',
      {
        editVerdict: (verdict) => ({
          ...verdict,
          appIntegrity: { ...verdict.appIntegrity, packageName: 'com.other.app' },
        }),
      },
    ),
    refused(
      'a verdict with a field name in another case',
      'Play Integrity verdict deviceIntegrity is missing',
      {
        editVerdict: ({ deviceIntegrity, ...verdict }) => ({
          ...verdict,
          DeviceIntegrity: deviceIntegrity,
        }),
      },
    ),
    refused('an unrecognized app', 'Play Integrity app verdict is UNRECOGNIZED_VERSION', {
      verdict: { appRecognitionVerdict: 'UNRECOGNIZED_VERSION' },
    }),
    refused(
      'an unevaluated app on a server that allows unrecognized ones',
      'Play Integrity app verdict is UNEVALUATED',
      { verdict: { appRecognitionVerdict: 'UNEVALUATED' } },
      'androidUnrecognizedApps',
    ),
    refused(
      'a device that only meets basic integrity',
      'Play Integrity device verdict does not meet',
      {
        verdict: { deviceRecognitionVerdict: ['MEETS_BASIC_INTEGRITY'] },
      },
    ),
    refused(
      'a proof with a field name in another case',
      'Play Integrity proof integrityToken is missing',
      {
        editProof: (json) => json.replace('"integrityToken"', '"IntegrityToken"'),
      },
    ),
    refused('a certificate chain in base64url', 'Invalid character', {
      editProof: (json) => json.replaceAll('+', '-').replaceAll('/', '_'),
    }),
    refused('a proof over 16 KiB', 'Play Integrity proof is too large', {
      editProof: (json) => json + ' '.repeat(16 * 1024),
    }),
  ]
}

export function registrationVectors(): HttpVectorFile {
  const fixtures = androidFixtures()
  const android = androidServers(fixtures)
  const maxKeyAgeSeconds = KEY_AGE_SECONDS
  const iosDevelopment = {
    appAttest: { appId: IOS_27_DEVICE.appId, environment: 'development' as const },
  }
  const servers: Record<string, VectorServer> = {
    iosDevelopment,
    iosProduction: { appAttest: { appId: IOS_27_DEVICE.appId } },
    iosOtherApp: { appAttest: { ...iosDevelopment.appAttest, appId: 'ABCDE12345.com.other.app' } },
    iosDevelopmentAndAndroid: { ...iosDevelopment, ...android.android },
    ...android,
  }
  return {
    servers: Object.fromEntries(
      Object.entries(servers).map(([name, server]) => [name, { ...server, maxKeyAgeSeconds }]),
    ),
    vectors: [
      ...requestShapeCases(),
      ...appAttestCases(),
      ...acceptedAndroidCases(fixtures),
      ...capturedChainCases(fixtures),
      ...refusedAndroidCases(fixtures),
    ].map(vectorOf),
  }
}
