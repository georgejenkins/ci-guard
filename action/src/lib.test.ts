import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import {
  alertWarnings,
  describePolicy,
  escapeData,
  get,
  exportVariables,
  getSetup,
  info,
  readRelease,
  unpackAgent,
  unsupported,
  warning,
  type Report,
} from './lib.ts'

async function tempDir(t: TestContext): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ci-guard-test-'))
  t.after(() => fs.rm(dir, { recursive: true, force: true }))
  return dir
}

function capture(t: TestContext, f: () => void): string {
  let out = ''
  const mock = t.mock.method(process.stdout, 'write', (s: string) => {
    out += s
    return true
  })
  f()
  mock.mock.restore()
  return out
}

test('text from the job cannot become a workflow command', t => {
  assert.equal(escapeData('50%\r\n::error::x'), '50%25%0D%0A::error::x')
  assert.equal(capture(t, () => warning('a\n::error::x')), '::warning title=ci-guard::a%0A::error::x\n')
  for (const s of ['::error::x', ' ::error::x', 'a\n::error::x', '\r::error::x', '##[error]x']) {
    const out = capture(t, () => info(s))
    assert.equal(out.split('\n').length, 2, s)
    assert.doesNotMatch(out, /::|^##\[/, s)
  }
})

test('the agent is unpacked only if its checksum matches', async t => {
  const dir = await tempDir(t)
  const data = Buffer.from('agent')
  await fs.writeFile(path.join(dir, 'ci-guard-agent-linux-amd64.gz'), gzipSync(data))
  const sum = path.join(dir, 'ci-guard-agent-linux-amd64.sha256')
  await fs.writeFile(sum, createHash('sha256').update(data).digest('hex') + '\n')
  const file = await unpackAgent(dir, dir)
  assert.deepEqual(await fs.readFile(file), data)
  assert.equal((await fs.stat(file)).mode & 0o777, 0o755)

  await fs.rm(file)
  await fs.writeFile(sum, '0'.repeat(64))
  await assert.rejects(unpackAgent(dir, dir), /SHA-256/)
  await assert.rejects(fs.stat(file))
})

test('unsupported runners are named', async t => {
  const dir = await tempDir(t)
  assert.match((await unsupported('darwin', 'arm64', dir)) ?? '', /only Linux/)
  assert.match((await unsupported('linux', 'arm64', dir)) ?? '', /arm64/)
  assert.match((await unsupported('linux', 'x64', dir)) ?? '', /systemd/)
  await fs.mkdir(path.join(dir, 'run/systemd/system'), { recursive: true })
  assert.equal(await unsupported('linux', 'x64', dir), undefined)
  await fs.writeFile(path.join(dir, '.dockerenv'), '')
  assert.match((await unsupported('linux', 'x64', dir)) ?? '', /Docker socket/)
  await fs.mkdir(path.join(dir, 'var/run'), { recursive: true })
  await fs.writeFile(path.join(dir, 'var/run/docker.sock'), '')
  assert.equal(await unsupported('linux', 'x64', dir), undefined)
})

test('requests to the agent', async t => {
  const socket = path.join(await tempDir(t), 's')
  const server = http.createServer((req, res) => {
    if (req.url === '/hang') return
    res.statusCode = req.url === '/ok' ? 200 : 500
    res.end('body ✓')
  })
  await new Promise<void>(r => server.listen(socket, r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  assert.equal(await get('/ok', socket), 'body ✓')
  await assert.rejects(get('/bad', socket), /status 500/)
  await assert.rejects(get('/hang', socket, 50), /in time/)
  await assert.rejects(get('/ok', socket + '-none'), /ENOENT/)
})

test('only high-confidence alerts become warnings, once each', () => {
  const a = { name: 'runner-memory-access', high: true, steps: [1], program: '/usr/bin/head' }
  const report: Report = {
    steps: [
      { index: 0, name: 'Set up job' },
      { index: 1, name: 'Build' },
    ],
    connections: [],
    lookups: [],
    requests: [],
    gaps: [],
    alerts: [
      a,
      a,
      { ...a, steps: [] },
      { ...a, name: 'raw-socket', high: false },
      { name: 'tampering', high: true, steps: [1], program: '', detail: 'monitoring stopped' },
    ],
  }
  assert.deepEqual(alertWarnings(report), [
    'runner-memory-access by head in step Build',
    'runner-memory-access by head',
    'tampering, because monitoring stopped in step Build',
  ])
})

test('an identity token is requested for the policy server only', async t => {
  let status = [500, 200]
  const requests: string[] = []
  const server = http.createServer((req, res) => {
    requests.push(`${req.url} ${req.headers.authorization}`)
    res.statusCode = status.shift() ?? 500
    res.end('{"value": "the-token"}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  const { port } = server.address() as { port: number }
  const env = { GITHUB_RUN_ATTEMPT: '2', 'INPUT_CHECK-RUN-ID': '5002', INPUT_TICKET: '', ACTIONS_ID_TOKEN_REQUEST_URL: `http://127.0.0.1:${port}/token?v=2`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'secret', GITHUB_REPOSITORY: 'example-org/api', 'INPUT_GITHUB-TOKEN': 'job', GITHUB_WORKFLOW_SHA: 'abc', GITHUB_WORKFLOW_REF: 'example-org/api/.github/workflows/ci.yml@refs/heads/main', GITHUB_JOB: 'build', GITHUB_WORKSPACE: '/work' }
  const release = { server: 'https://policy.example.com', standalone: false, github_firewall: false, settings: 'version: 1', maximum: '' }
  let out = ''
  // The test runner writes its results, as bytes, to the same place.
  const write = process.stdout.write.bind(process.stdout)
  const mock = t.mock.method(process.stdout, 'write', (s: string | Uint8Array) => (typeof s === 'string' ? ((out += s), true) : write(s)))

  const good = await getSetup(release, env, 1)
  const printed = out
  status = []
  const failed = await getSetup(release, env, 1)
  const ticketed = await getSetup(release, { ...env, INPUT_TICKET: 'the-ticket' }, 1)
  const masked = out
  const none = await getSetup(release, {}, 1)
  const standalone = await getSetup({ ...release, server: '', standalone: true }, env, 1)
  const monitored = await getSetup({ ...release, server: '' }, { ...env, INPUT_TICKET: 'the-ticket' }, 1)
  mock.mock.restore()

  assert.deepEqual(good, { ...release, ticket: '', check_run_id: '5002', run_attempt: '2', token: 'the-token', error: '', repository: 'example-org/api', github_token: 'job', commit: 'abc', workflow_ref: 'example-org/api/.github/workflows/ci.yml@refs/heads/main', job: 'build', workspace: '/work' })
  assert.equal(requests[0], '/token?v=2&audience=https%3A%2F%2Fpolicy.example.com Bearer secret')
  assert.equal(printed, '::add-mask::the-token\n')
  assert.equal(failed.token, '')
  assert.match(failed.error, /status 500/)
  assert.equal(requests.length, 6)
  // A job with a ticket needs no token, even if it can have one.
  assert.deepEqual(ticketed, { ...good, ticket: 'the-ticket', token: '' })
  assert.match(masked, /\n::add-mask::the-ticket\n$/)
  // Pull requests from forks can't have a token. That isn't an error.
  assert.deepEqual(none, { ...release, ticket: '', check_run_id: '', run_attempt: '', token: '', error: '', repository: '', github_token: '', commit: '', workflow_ref: '', job: '', workspace: '' })
  assert.equal(standalone.token + standalone.error, '')
  // Without a server only the repository's own policy matters.
  assert.deepEqual([monitored.token, monitored.ticket, monitored.github_token, monitored.job], ['', '', 'job', 'build'])
})

test('the policy server and standalone mode come from the release', async t => {
  const dir = await tempDir(t)
  const write = (name: string, text: string): Promise<void> => fs.writeFile(path.join(dir, name), text)
  const release = (): ReturnType<typeof readRelease> => readRelease(path.join(dir, 'dist'))
  await write('config.json', '{"server": "https://policy.example.com"}')
  assert.deepEqual(await release(), { server: 'https://policy.example.com', standalone: false, github_firewall: false, settings: '', maximum: '' })
  await write('settings.yml', 'version: 1')
  await write('config.json', '{"server": "", "standalone": true}')
  await assert.rejects(release(), /needs maximum-policy.yml/)
  await write('maximum-policy.yml', 'version: 1')
  assert.deepEqual(await release(), { server: '', standalone: true, github_firewall: false, settings: 'version: 1', maximum: 'version: 1' })
  for (const [config, error] of [
    ['{}', /no server/],
    ['{"server": "", "standalone": "yes"}', /true or false/],
    ['{"server": "", "github_firewall": 1}', /true or false/],
    ['{"server": "https://policy.example.com", "standalone": true}', /both/],
  ] as const) {
    await write('config.json', config)
    await assert.rejects(release(), error)
  }
})

test('variables are set one per line', async t => {
  const file = path.join(await tempDir(t), 'env')
  await fs.writeFile(file, '')
  process.env['GITHUB_ENV'] = file
  t.after(() => delete process.env['GITHUB_ENV'])
  const paths = path.join(path.dirname(file), 'path')
  process.env['GITHUB_PATH'] = paths
  t.after(() => delete process.env['GITHUB_PATH'])
  await exportVariables({ A: '/x', B: 'y=z' }, ['/home/runner/bin'])
  assert.equal(await fs.readFile(file, 'utf8'), 'A=/x\nB=y=z\n')
  assert.equal(await fs.readFile(paths, 'utf8'), '/home/runner/bin\n')
  await assert.rejects(exportVariables({ A: 'x\nB=y' }), /can't be set/)
})

test('the policy is described', () => {
  assert.equal(describePolicy(null), '')
  assert.equal(describePolicy({ name: 'build.yml', mode: 'monitor' }), ' Policy: build.yml, monitor mode.')
  assert.equal(
    describePolicy({ name: '.github/ci-policy.yml', mode: 'enforce', entry: 'ci.yml/go' }),
    ' Policy: .github/ci-policy.yml with the entry ci.yml/go, enforce mode.',
  )
  assert.equal(describePolicy({ name: '', mode: 'enforce', reason: 'Why.' }), ' Policy: strict default, enforce mode. Why.')
})
