import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import { alertWarnings, escapeData, get, info, unpackAgent, unsupported, warning, type Report } from './lib.ts'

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
    gaps: [],
    alerts: [a, a, { ...a, steps: [] }, { ...a, name: 'raw-socket', high: false }],
  }
  assert.deepEqual(alertWarnings(report), ['runner-memory-access by head in step Build', 'runner-memory-access by head'])
})
