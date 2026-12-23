import type { AttestedKeyRecord, IssuedChallenge } from '@peage/core'

import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { createRedisStore, type RedisCommands } from '../index.ts'

type StoredValue = { description: string; redisKey: string; redisValue: string }
type UnreadableValue = { description: string; redisValue: string }

type SharedRecords = {
  challenges: (StoredValue & { challenge: IssuedChallenge })[]
  keys: (StoredValue & { key: AttestedKeyRecord })[]
  unreadableChallenges: UnreadableValue[]
  unreadableKeys: UnreadableValue[]
}

/** The Go store checks the same file, so that both can use one Redis. */
const shared: SharedRecords = JSON.parse(
  readFileSync(
    new URL('../../../../tests/conformance/vectors/redis-records.json', import.meta.url),
    'utf8',
  ),
)

function redisIn(values: Map<string, string>): RedisCommands {
  return {
    get: async (key) => values.get(key) ?? null,
    getDel: async (key) => values.get(key) ?? null,
    set: async (key, value) => values.set(key, value),
    del: async (key) => values.delete(key),
  }
}

function storeHolding(redisValue: string) {
  const redis = {
    ...redisIn(new Map()),
    get: async () => redisValue,
    getDel: async () => redisValue,
  }
  return createRedisStore({ redis })
}

describe('records shared with the Go store', () => {
  it.each(shared.challenges)('writes and reads a $description', async (vector) => {
    const values = new Map<string, string>()
    const store = createRedisStore({ redis: redisIn(values) })
    await store.saveChallenge(vector.challenge)
    expect([...values]).toStrictEqual([[vector.redisKey, vector.redisValue]])
    expect(await store.takeChallenge(vector.challenge)).toStrictEqual(vector.challenge)
  })

  it.each(shared.keys)('writes and reads a $description', async (vector) => {
    const values = new Map<string, string>()
    const store = createRedisStore({ redis: redisIn(values) })
    await store.saveAttestedKey(vector.key)
    expect([...values]).toStrictEqual([[vector.redisKey, vector.redisValue]])
    expect(await store.loadAttestedKey(vector.key)).toStrictEqual(vector.key)
  })

  it.each(shared.unreadableChallenges)('misses a challenge: $description', async (vector) => {
    const store = storeHolding(vector.redisValue)
    expect(await store.takeChallenge({ value: 'any', platform: 'app-attest' })).toBeNull()
  })

  it.each(shared.unreadableKeys)('misses a key: $description', async (vector) => {
    const store = storeHolding(vector.redisValue)
    expect(await store.loadAttestedKey({ keyId: 'any' })).toBeNull()
  })
})
