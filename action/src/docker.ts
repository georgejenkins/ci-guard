// A job with container: runs this action inside that container. The agent has
// to run on the VM, so helper containers do what the action can't do itself.
import * as fs from 'node:fs/promises'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'

// The runner mounts this into every job container.
export const dockerSocket = '/var/run/docker.sock'

interface Self {
  Image: string
  Mounts: { Source: string; Destination: string }[]
}

/** Setup normally takes seconds. The agent gives up after 6 minutes and then says why. */
export const setupLimit = 7 * 60_000

function request(method: string, resource: string, body: unknown, socketPath: string, timeout: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : JSON.stringify(body)
    const headers = data === undefined ? {} : { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }
    const req = http.request({ socketPath, method, path: resource, headers, timeout }, res => {
      const chunks: Buffer[] = []
      res.on('data', (c: Buffer) => chunks.push(c))
      res.on('error', reject)
      res.on('end', () => {
        const out = Buffer.concat(chunks)
        if ((res.statusCode ?? 500) < 300) resolve(out)
        else reject(new Error(`Docker returned status ${res.statusCode}: ${out.toString('utf8').trim().slice(0, 500)}`))
      })
    })
    req.on('timeout', () => req.destroy(new Error('Docker did not answer in time')))
    req.on('error', reject)
    req.end(data)
  })
}

/** Finds this container's ID in its mounts, or falls back to its host name. */
export function containerId(mountinfo: string, hostname: string): string {
  return /\/containers\/([0-9a-f]{64})\/(?:hostname|hosts|resolv\.conf) /.exec(mountinfo)?.[1] ?? hostname
}

/** Translates a path in this container to the VM's path for the same file. */
export function hostPath(self: Self, file: string): string {
  const mount = self.Mounts.filter(m => file === m.Destination || file.startsWith(m.Destination + '/')).sort(
    (a, b) => b.Destination.length - a.Destination.length,
  )[0]
  if (!mount) throw new Error(`${file} is not shared with the VM`)
  return mount.Source + file.slice(mount.Destination.length)
}

/** Splits container output, which Docker sends as frames with a header. */
export function splitOutput(data: Buffer): { stdout: string; stderr: string } {
  const out: Buffer[] = []
  const err: Buffer[] = []
  for (let i = 0; i + 8 <= data.length; ) {
    const end = i + 8 + data.readUInt32BE(i + 4)
    ;(data[i] === 2 ? err : out).push(data.subarray(i + 8, end))
    i = end
  }
  return { stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') }
}

async function findSelf(socket: string): Promise<Self> {
  const id = containerId(await fs.readFile('/proc/self/mountinfo', 'utf8'), os.hostname())
  return JSON.parse((await request('GET', `/containers/${id}/json`, undefined, socket, 30_000)).toString('utf8')) as Self
}

async function run(self: Self, entrypoint: string[], hostConfig: object, socket: string, timeout: number): Promise<string> {
  const created = await request(
    'POST',
    '/containers/create',
    {
      // This job's own image is always there, so nothing is downloaded.
      Image: self.Image,
      Entrypoint: entrypoint,
      Cmd: [],
      User: '0',
      WorkingDir: '/',
      Healthcheck: { Test: ['NONE'] },
      HostConfig: { LogConfig: { Type: 'json-file' }, ...hostConfig },
    },
    socket,
    30_000,
  )
  const { Id: id } = JSON.parse(created.toString('utf8')) as { Id: string }
  try {
    await request('POST', `/containers/${id}/start`, undefined, socket, 30_000)
    const wait = await request('POST', `/containers/${id}/wait`, undefined, socket, timeout)
    const { StatusCode: status } = JSON.parse(wait.toString('utf8')) as { StatusCode: number }
    const { stdout, stderr } = splitOutput(await request('GET', `/containers/${id}/logs?stdout=1&stderr=1`, undefined, socket, 30_000))
    if (status !== 0) throw new Error(stderr.trim() || `the helper container exited with ${status}`)
    return stdout
  } finally {
    await request('DELETE', `/containers/${id}?force=1&v=1`, undefined, socket, 30_000).catch(() => undefined)
  }
}

/** Returns the VM's path for a file in this container. */
export async function onHost(file: string, socket = dockerSocket): Promise<string> {
  return hostPath(await findSelf(socket), file)
}

/** Installs the agent on the VM. This needs full access to the VM, like sudo does. */
export async function installOnHost(agent: string, setup?: string, socket = dockerSocket): Promise<string> {
  const self = await findSelf(socket)
  const mounted = (file: string): string => path.posix.join('/host', hostPath(self, file))
  const command = [mounted(agent), 'install', '--root', '/host', ...(setup ? ['--setup', mounted(setup)] : [])]
  const hostConfig = {
    Privileged: true,
    PidMode: 'host',
    NetworkMode: 'host',
    Mounts: [{ Type: 'bind', Source: '/', Target: '/host' }],
  }
  return run(self, command, hostConfig, socket, setupLimit)
}

/** Reads one resource from the agent on the VM, with no special access. */
export async function getFromHost(resource: string, socket = dockerSocket): Promise<string> {
  const hostConfig = {
    NetworkMode: 'none',
    CapDrop: ['ALL'],
    Mounts: [
      { Type: 'bind', Source: '/run/ci-guard', Target: '/run/ci-guard', ReadOnly: true },
      { Type: 'bind', Source: '/usr/lib/ci-guard/ci-guard-agent', Target: '/ci-guard-agent', ReadOnly: true },
    ],
  }
  return run(await findSelf(socket), ['/ci-guard-agent', 'get', resource], hostConfig, socket, 60_000)
}
