```ts
import { createPeageClient } from '@peage/react-native'

const peage = createPeageClient({ baseUrl: 'https://api.example.com' })
const response = await peage.fetch('/api/hello')
```
