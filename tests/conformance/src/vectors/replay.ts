import { createPeage, type PeageExpressConfig } from '@peage/express'
import { createMemoryStore } from '@peage/store-memory'
import express from 'express'
import { type IncomingMessage, request as httpRequest } from 'node:http'

import type { HttpVector, VectorRequest, VectorServer } from './types.ts'

import { serve } from '../servers.ts'

function playIntegrityConfigOf(server: VectorServer): PeageExpressConfig['playIntegrity'] {
  if (!server.playIntegrity) {
    return undefined
  }
  const { trustedRoots, revokedSerialNumbers, ...playIntegrity } = server.playIntegrity
  const loadRevokedSerialNumbers = async () => new Set(revokedSerialNumbers)
  return {
    ...playIntegrity,
    keyAttestation: trustedRoots
      ? { trustedRoots, loadRevokedSerialNumbers }
      : { loadRevokedSerialNumbers },
  }
}

function configOf(
  server: VectorServer,
  hooks: Pick<PeageExpressConfig, 'store' | 'onEvent'>,
): PeageExpressConfig {
  const { appAttest, debugToken, maxKeyAgeSeconds, maxBodyBytes } = server
  const playIntegrity = playIntegrityConfigOf(server)
  const common = { ...hooks, debugToken, maxKeyAgeSeconds, maxBodyBytes }
  if (appAttest) {
    return { ...common, appAttest, playIntegrity }
  }
  if (playIntegrity) {
    return { ...common, playIntegrity }
  }
  throw new Error('The vector names a server that is missing or has no platform')
}

/** Starts the vector's server in its state; every path but the registration ones is protected. */
export async function startVectorServer(server: VectorServer, vector: HttpVector) {
  const store = createMemoryStore()
  await Promise.all(vector.storedChallenges.map((challenge) => store.saveChallenge(challenge)))
  await Promise.all(vector.storedKeys.map((record) => store.saveAttestedKey(record)))

  const errors: string[] = []
  const peage = createPeage(
    configOf(server, {
      store,
      onEvent: (event) => {
        if ('error' in event) {
          errors.push(event.error.message)
        }
      },
    }),
  )
  const app = express()
  app.use(peage.router)
  app.use(peage.protect, (_req, res) => {
    res.end()
  })
  return { baseUrl: await serve(app), store, errors }
}

function bodyBytesOf({ body, bodyBase64 }: VectorRequest): Buffer {
  return bodyBase64 === undefined ? Buffer.from(body ?? '') : Buffer.from(bodyBase64, 'base64')
}

/** Sends the target as it is; `fetch` would normalize it. */
export async function send(baseUrl: string, request: VectorRequest): Promise<IncomingMessage> {
  const { hostname, port } = new URL(baseUrl)
  const { promise, resolve, reject } = Promise.withResolvers<IncomingMessage>()
  httpRequest(
    {
      hostname,
      port,
      method: request.method,
      path: request.target,
      headers: request.headers,
      agent: false,
    },
    resolve,
  )
    .on('error', reject)
    .end(bodyBytesOf(request))
  const response = await promise
  response.resume()
  return response
}
