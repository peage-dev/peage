import { canonicalRequestVectors } from './canonicalRequests.ts'
import { writeVectors } from './files.ts'
import { protectedRequestVectors } from './protectedRequests.ts'
import { registrationVectors } from './registrations.ts'

writeVectors('canonical-requests.json', canonicalRequestVectors())
writeVectors('registrations.json', registrationVectors())
writeVectors('protected-requests.json', protectedRequestVectors())
