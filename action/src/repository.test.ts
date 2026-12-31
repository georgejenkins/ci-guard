import assert from 'node:assert/strict'
import * as http from 'node:http'
import { test } from 'node:test'
import { couldEnforce, onlyMonitors } from './repository.ts'

test('a policy file only monitors if nothing in it enforces', () => {
  for (const file of ['version: 1\nmode: monitor\n', 'mode:  monitor # enforce later\nversion: 1', '# mode: enforce\r\nmode: monitor\r\njobs:\r\n  ci.yml/a: { mode: monitor }\r\n']) {
    assert.equal(onlyMonitors(file), true, file)
  }
  for (const file of ['', 'version: 1\n', 'mode: enforce', '# mode: monitor\nversion: 1', 'mode: monitor\njobs:\n  ci.yml/a: { mode: enforce }\n', 'jobs:\n  ci.yml/a:\n    mode: monitor\n', 'mode: monitor\njobs: { ci.yml/a: { "mode": "enforce" } }']) {
    assert.equal(onlyMonitors(file), false, file)
  }
})

test('without the agent, GitHub says whether a repository has a policy that could be enforced', async t => {
  let commit = 200
  let status = 200
  let file = ''
  const requests: string[] = []
  const server = http.createServer((req, res) => {
    requests.push(`${req.url} ${req.headers.authorization}`)
    const first = req.url === '/repos/example-org/api/commits/HEAD'
    res.statusCode = first ? commit : status
    res.end(first ? 'abc123' : file)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  const { port } = server.address() as { port: number }
  const ask = (): Promise<boolean> => couldEnforce({ GITHUB_REPOSITORY: 'example-org/api', 'INPUT_GITHUB-TOKEN': 'job' }, `http://127.0.0.1:${port}`)

  file = 'mode: monitor'
  assert.equal(await ask(), false)
  assert.deepEqual(requests, ['/repos/example-org/api/commits/HEAD Bearer job', '/repos/example-org/api/contents/.github/ci-policy.yml?ref=abc123 Bearer job'])
  file = 'mode: enforce'
  assert.equal(await ask(), true)
  status = 404
  assert.equal(await ask(), false)
  status = 500
  assert.equal(await ask(), true)
  // Without access, a file would seem to be missing too.
  status = commit = 404
  assert.equal(await ask(), true)
  assert.equal(await couldEnforce({ GITHUB_REPOSITORY: 'example-org/api' }, 'http://127.0.0.1:1'), true)
})
