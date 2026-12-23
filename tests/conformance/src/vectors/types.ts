import type {
  AppAttestConfig,
  AttestedKeyRecord,
  IssuedChallenge,
  PlayIntegrityConfig,
} from '@peage/express'

/** A request to sign and the bytes it must turn into. Byte strings are lowercase hex. */
export type CanonicalRequestVector = {
  description: string
  unixSeconds: number
  method: string
  path: string
  body: string
  bucket: number
  canonicalBytes: string
  clientDataHash: string
}

export type VectorServer = {
  appAttest?: AppAttestConfig
  playIntegrity?: Omit<PlayIntegrityConfig, 'keyAttestation'> & {
    /** PEM. Google's own roots when absent. */
    trustedRoots?: string[]
    revokedSerialNumbers: string[]
  }
  debugToken?: string
  maxKeyAgeSeconds?: number
  maxBodyBytes?: number
}

export type VectorRequest = {
  method: string
  /** The request-target, exactly as on the request line. */
  target: string
  headers: Record<string, string>
  /** Text. At most one of `body` and `bodyBase64` is present. */
  body?: string
  bodyBase64?: string
}

/** One HTTP request to a server in a known state, and the answer it must give. */
export type HttpVector = {
  description: string
  /** A name in the file's `servers`. */
  server: string
  /** The server's clock, Unix milliseconds. */
  now: number
  storedChallenges: IssuedChallenge[]
  storedKeys: AttestedKeyRecord[]
  request: VectorRequest
  response: {
    status: number
    /** The whole header; the response must not have one when absent. */
    wwwAuthenticate?: string
  }
  /** The record the server must have stored, for an accepted registration. */
  registeredKey?: AttestedKeyRecord
  /** Informative: how the TypeScript server's error message starts. */
  referenceError?: string
}

export type HttpVectorFile = {
  servers: Record<string, VectorServer>
  vectors: HttpVector[]
}
