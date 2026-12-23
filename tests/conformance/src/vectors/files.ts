import { readFileSync, writeFileSync } from 'node:fs'

import type { CanonicalRequestVector, HttpVectorFile } from './types.ts'

type VectorFiles = {
  'canonical-requests.json': CanonicalRequestVector[]
  'registrations.json': HttpVectorFile
  'protected-requests.json': HttpVectorFile
}

function urlOf(name: keyof VectorFiles): URL {
  return new URL(`../../vectors/${name}`, import.meta.url)
}

/** The files are only written by `writeVectors`, which checks their type. */
export function readVectors<Name extends keyof VectorFiles>(name: Name): VectorFiles[Name] {
  const content: VectorFiles[Name] = JSON.parse(readFileSync(urlOf(name), 'utf8'))
  return content
}

export function writeVectors<Name extends keyof VectorFiles>(
  name: Name,
  content: VectorFiles[Name],
): void {
  writeFileSync(urlOf(name), `${JSON.stringify(content, null, 2)}\n`)
}
