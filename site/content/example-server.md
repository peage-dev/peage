```ts
import { createPeage, verifiedRequestOf } from '@peage/express'
import { createMemoryStore } from '@peage/store-memory'
import express from 'express'

const peage = createPeage({
  appAttest: { appId: 'ABCDE12345.com.example.app' },
  playIntegrity: {
    packageName: 'com.example.app',
    decryptionKey: '<base64 key from Play Console>',
    verificationKey: '<base64 key from Play Console>',
  },
  store: createMemoryStore(), // createRedisStore({ redis: fromIoredis(client) }) in production
})

const app = express()
app.use(peage.router)
app.get('/api/hello', peage.protect, (_req, res) => {
  const request = verifiedRequestOf(res)
  res.json({ keyId: request.debug ? null : request.keyId })
})
```
