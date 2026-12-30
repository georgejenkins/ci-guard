import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { gunzipSync } from 'node:zlib'
import { dockerSocket, getFromHost, installOnHost } from './docker.ts'

export const agentSocket = '/run/ci-guard/agent.sock'

export interface Health {
  healthy: boolean
  started: string
  tetragon: string
  problems: string[]
}

export interface Alert {
  name: string
  high: boolean
  steps: number[]
  program: string
}

export interface Report {
  steps: { index: number; name: string }[]
  connections: unknown[]
  alerts: Alert[]
  gaps: string[]
}

/** Escapes text so that it can't end a workflow command or start another. */
export function escapeData(s: string): string {
  return s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')
}

export function warning(message: string): void {
  process.stdout.write(`::warning title=ci-guard::${escapeData(message)}\n`)
}

/** Prints text from the job, which must not be read as a workflow command. */
export function info(message: string): void {
  process.stdout.write(message.replace(/[\r\n]+/g, ' ').replace(/^\s*(::|##\[)/, ' $1').replace(/::/g, ': :') + '\n')
}

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** Keeps a value for this action's later hooks. */
export async function saveState(name: string, value: string): Promise<void> {
  const file = process.env['GITHUB_STATE']
  if (file) await fs.appendFile(file, `${name}=${value}\n`)
}

export function getState(name: string): string {
  return process.env[`STATE_${name}`] ?? ''
}

/** Reads one resource from the agent, wherever this job runs. */
export async function read(resource: string): Promise<string> {
  return (await inContainer()) ? getFromHost(resource) : get(resource)
}

/** Reads one resource from the agent's socket. */
export function get(resource: string, socketPath = agentSocket, timeout = 30_000): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.get({ socketPath, path: resource, timeout }, res => {
      const chunks: Buffer[] = []
      res.on('data', (c: Buffer) => chunks.push(c))
      res.on('error', reject)
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        if (res.statusCode === 200) resolve(body)
        else reject(new Error(`the agent returned status ${res.statusCode}`))
      })
    })
    req.on('timeout', () => req.destroy(new Error('the agent did not answer in time')))
    req.on('error', reject)
  })
}

/** Returns why this runner can't be monitored, or undefined if it can. */
export async function unsupported(platform: string, arch: string, root = '/'): Promise<string | undefined> {
  if (platform !== 'linux') return 'only Linux runners are supported'
  if (arch !== 'x64') return `${arch} runners aren't supported yet`
  if (await inContainer(root)) {
    if (await exists(path.join(root, dockerSocket))) return undefined
    return "this container can't reach the VM's Docker socket"
  }
  if (!(await exists(path.join(root, 'run/systemd/system')))) {
    return "runners without systemd, such as ubuntu-slim, aren't supported"
  }
  return undefined
}

export function inContainer(root = '/'): Promise<boolean> {
  return exists(path.join(root, '.dockerenv'))
}

async function exists(file: string): Promise<boolean> {
  return fs.access(file).then(
    () => true,
    () => false,
  )
}

/** Unpacks the agent that ships with this action, after checking its SHA-256. */
export async function unpackAgent(dist: string, dir: string): Promise<string> {
  const data = gunzipSync(await fs.readFile(path.join(dist, 'ci-guard-agent-linux-amd64.gz')))
  const want = (await fs.readFile(path.join(dist, 'ci-guard-agent-linux-amd64.sha256'), 'utf8')).trim()
  const got = createHash('sha256').update(data).digest('hex')
  if (got !== want) throw new Error(`the agent's SHA-256 is ${got}, not ${want}`)
  const file = path.join(dir, 'ci-guard-agent')
  await fs.writeFile(file, data, { mode: 0o755 })
  return file
}

/** Installs and starts the agent, with the runner's passwordless sudo or Docker. */
export async function install(dist: string): Promise<Health> {
  const dir = await fs.mkdtemp(path.join(process.env['RUNNER_TEMP'] || os.tmpdir(), 'ci-guard-'))
  try {
    const agent = await unpackAgent(dist, dir)
    return JSON.parse(await ((await inContainer()) ? installOnHost(agent) : installWithSudo(agent))) as Health
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
}

function installWithSudo(agent: string): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile('sudo', ['-n', agent, 'install'], { timeout: 180_000 }, (err, stdout, stderr) => {
      if (err) reject(new Error(stderr.trim() || err.message))
      else resolve(stdout)
    })
  })
}

/** Adds to this job's summary page. */
export async function writeSummary(markdown: string): Promise<void> {
  const file = process.env['GITHUB_STEP_SUMMARY']
  if (file) await fs.appendFile(file, markdown + '\n')
}

/** Describes the alerts worth a warning on the run page, one per kind and step. */
export function alertWarnings(report: Report): string[] {
  const lines = new Set<string>()
  for (const a of report.alerts) {
    if (!a.high) continue
    const steps = a.steps.map(i => report.steps[i]?.name ?? 'unknown').join(' or ')
    lines.add(`${a.name} by ${path.basename(a.program)}${steps ? ` in step ${steps}` : ''}`)
  }
  // GitHub shows at most ten warnings from a step.
  return [...lines].slice(0, 9)
}
