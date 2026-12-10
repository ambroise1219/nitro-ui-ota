import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  createRuntimeDescriptor,
  runtimeFingerprintPayload,
  validateRuntimeDescriptor,
} from '@ota/nitroui-adapter/runtime-descriptor'

const input = JSON.parse(readFileSync(new URL('./fixtures/runtime-input.json', import.meta.url), 'utf8'))
const descriptor = createRuntimeDescriptor(input)
assert.deepEqual(validateRuntimeDescriptor(descriptor), descriptor)
assert.equal(descriptor.fingerprint, 'sha256:68d6727ceda2a3993f870aa0a44352974a9036831f834d2481004f32473bfe7f')
assert.equal(runtimeFingerprintPayload(descriptor).nativeBuild.configurationSha256, input.nativeBuild.configurationSha256)
assert.throws(() => validateRuntimeDescriptor({ ...descriptor, fingerprint: 'sha256:' + '0'.repeat(64) }))
console.log('Node runtime-descriptor subpath verified.')
