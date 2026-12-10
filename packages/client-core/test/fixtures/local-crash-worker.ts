import { LocalOtaClient } from '../../src/local'
const input = JSON.parse(process.env.OTA_TEST_INPUT!)
const client = LocalOtaClient.open({
  directory: input.directory, identity: input.identity, embedded: input.embedded,
  publicKeys: new Map([['test-key', input.publicPem]]), now: () => new Date(input.now),
  download: async () => (async function* () {
    yield Buffer.from('b')
    process.kill(process.pid, 'SIGKILL')
  })(),
})
if (input.mode === 'boot') {
  const selected = client.beginBoot()
  if (selected.source !== 'pending' || !selected.attemptId) process.exit(2)
  process.kill(process.pid, 'SIGKILL')
} else {
  await client.verifyAndStageRelease(input.response)
  process.exit(3)
}
