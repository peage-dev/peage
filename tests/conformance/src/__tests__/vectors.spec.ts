import { assertionBucket, canonicalRequestBytes } from '@peage/protocol'
import { sha256 } from '@peage/tests'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { HttpVector } from '../vectors/types.ts'

import { closeServers } from '../servers.ts'
import { readVectors } from '../vectors/files.ts'
import { send, startVectorServer } from '../vectors/replay.ts'

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex')
}

describe('canonical-requests.json', () => {
  it.each(readVectors('canonical-requests.json'))('$description', (vector) => {
    const canonicalBytes = canonicalRequestBytes({
      bucket: assertionBucket(vector.unixSeconds),
      method: vector.method,
      path: vector.path,
      bodyDigest: sha256(Buffer.from(vector.body, 'hex')),
    })
    expect(assertionBucket(vector.unixSeconds)).toBe(vector.bucket)
    expect(hex(canonicalBytes)).toBe(vector.canonicalBytes)
    expect(hex(sha256(canonicalBytes))).toBe(vector.clientDataHash)
  })
})

function expectReferenceError(errors: string[], vector: HttpVector): void {
  if (vector.referenceError === undefined) {
    expect(errors).toStrictEqual([])
    return
  }
  expect(errors).toHaveLength(1)
  expect(errors[0]?.slice(0, vector.referenceError.length)).toBe(vector.referenceError)
}

describe.each(['registrations.json', 'protected-requests.json'] as const)('%s', (file) => {
  const { servers, vectors } = readVectors(file)

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] })
  })

  afterEach(() => {
    vi.useRealTimers()
    closeServers()
  })

  it('gives every vector its own description', () => {
    expect(new Set(vectors.map((vector) => vector.description)).size).toBe(vectors.length)
  })

  it.each(vectors)('$description', async (vector) => {
    vi.setSystemTime(vector.now)
    const { baseUrl, store, errors } = await startVectorServer(servers[vector.server] ?? {}, vector)
    const response = await send(baseUrl, vector.request)

    expect({
      status: response.statusCode,
      wwwAuthenticate: response.headers['www-authenticate'],
    }).toStrictEqual({
      status: vector.response.status,
      wwwAuthenticate: vector.response.wwwAuthenticate,
    })
    expectReferenceError(errors, vector)
    if (vector.registeredKey) {
      const { keyId } = vector.registeredKey
      expect(await store.loadAttestedKey({ keyId })).toEqual(vector.registeredKey)
    }
  })
})
