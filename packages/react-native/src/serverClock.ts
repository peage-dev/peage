import { serverTimeOf } from './headers.ts'

type ServerClock = {
  unixSeconds: () => number
  synchronize: (response: Response) => void
  reset: () => void
}

/** The phone's clock, corrected by the last `synchronize` until `reset`. */
export function createServerClock(): ServerClock {
  let offsetMs = 0

  function unixSeconds(): number {
    return Math.floor((Date.now() + offsetMs) / 1000)
  }

  function synchronize(response: Response): void {
    const serverTime = serverTimeOf(response)
    if (serverTime !== undefined) {
      offsetMs = serverTime - Date.now()
    }
  }

  function reset(): void {
    offsetMs = 0
  }

  return { unixSeconds, synchronize, reset }
}
