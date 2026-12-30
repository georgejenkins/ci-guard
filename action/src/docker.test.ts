import assert from 'node:assert/strict'
import * as fs from 'node:fs/promises'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { test } from 'node:test'
import { containerId, getFromHost, hostPath, installOnHost, splitOutput } from './docker.ts'

const id = 'ab'.repeat(32)

test('the container finds itself', () => {
  const line = `700 690 254:1 /var/lib/docker/containers/${id}/hostname /etc/hostname rw,relatime - ext4 /dev/root rw\n`
  assert.equal(containerId('1 2 0:1 / / rw - overlay overlay rw\n' + line, 'name'), id)
  assert.equal(containerId('', 'name'), 'name')
})

test('paths are translated through the closest mount', () => {
  const self = {
    Image: '',
    Mounts: [
      { Source: '/home/runner/work', Destination: '/__w' },
      { Source: '/home/runner/work/_temp', Destination: '/__w/_temp' },
      { Source: '/x', Destination: '/__w/_te' },
    ],
  }
  assert.equal(hostPath(self, '/__w/_temp/a/b'), '/home/runner/work/_temp/a/b')
  assert.equal(hostPath(self, '/__w/repo'), '/home/runner/work/repo')
  assert.throws(() => hostPath(self, '/tmp/a'), /not shared/)
})

const frame = (stream: number, s: string): Buffer => {
  const head = Buffer.alloc(8)
  head[0] = stream
  head.writeUInt32BE(Buffer.byteLength(s), 4)
  return Buffer.concat([head, Buffer.from(s)])
}

test('output streams are separated', () => {
  const data = Buffer.concat([frame(1, 'a✓'), frame(2, 'err'), frame(1, 'b')])
  assert.deepEqual(splitOutput(data), { stdout: 'a✓b', stderr: 'err' })
})

test('helper containers are created with the right access and removed', async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ci-guard-test-'))
  t.after(() => fs.rm(dir, { recursive: true, force: true }))
  const calls: string[] = []
  const bodies: Record<string, any>[] = []
  let status = 0
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', d => (body += d))
    req.on('end', () => {
      calls.push(`${req.method} ${req.url}`)
      if (req.method === 'GET' && req.url?.endsWith('/json')) {
        res.end(JSON.stringify({ Image: 'sha256:1', Mounts: [{ Source: '/home/runner/work', Destination: '/__w' }] }))
      } else if (req.url === '/containers/create') {
        bodies.push(JSON.parse(body))
        res.statusCode = 201
        res.end('{"Id":"h1"}')
      } else if (req.url?.endsWith('/wait')) res.end(JSON.stringify({ StatusCode: status }))
      else if (req.url?.includes('/logs')) res.end(Buffer.concat([frame(1, 'result'), frame(2, 'why it failed')]))
      else {
        res.statusCode = 204
        res.end()
      }
    })
  })
  const socket = path.join(dir, 's')
  await new Promise<void>(r => server.listen(socket, r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })

  assert.equal(await installOnHost('/__w/_temp/x/agent', '/__w/_temp/x/identity.json', socket), 'result')
  const onHost = '/host/home/runner/work/_temp/x'
  assert.deepEqual(bodies[0]?.Entrypoint, [`${onHost}/agent`, 'install', '--root', '/host', '--identity', `${onHost}/identity.json`])
  assert.equal(bodies[0]?.Image, 'sha256:1')
  assert.equal(calls.at(-1), 'DELETE /containers/h1?force=1&v=1')

  assert.equal(await getFromHost('/report', socket), 'result')
  const host = bodies[1]?.HostConfig
  assert.equal(host.Privileged, undefined)
  assert.equal(host.NetworkMode, 'none')
  assert.ok(host.Mounts.every((m: { ReadOnly: boolean }) => m.ReadOnly))

  status = 1
  await assert.rejects(getFromHost('/report', socket), /why it failed/)
  assert.equal(calls.at(-1), 'DELETE /containers/h1?force=1&v=1')
})
