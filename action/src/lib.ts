import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs/promises'
import * as http from 'node:http'
import * as os from 'node:os'
import * as path from 'node:path'
import { gunzipSync } from 'node:zlib'
import { dockerSocket, getFromHost, installOnHost, onHost, setupLimit } from './docker.ts'

export const agentSocket = '/run/ci-guard/agent.sock'

export interface Policy {
  name: string
  mode: string
  /** What the repository's own policy calls this job, if it has rules for it. */
  entry?: string
  reason?: string
}

export interface Health {
  state: 'starting' | 'ready' | 'failed'
  /** Why the agent failed. */
  error?: string
  /** A failure or a problem must fail the job. */
  enforced: boolean
  started: string
  tetragon: string
  problems: string[]
  policy: Policy | null
  /** Variables that later steps need, and folders with programs. */
  env?: Record<string, string>
  path?: string[]
}

/** What this release of the action says about policies. */
export interface Release {
  /** The policy server's address, or empty if there is none. */
  server: string
  /** The maximum policy caps repositories' own, and jobs of a repository without one get the strict default. */
  standalone: boolean
  /** Jobs in enforce mode must also use GitHub's own firewall, with matching rules. */
  github_firewall: boolean
  /** The contents of settings.yml and maximum-policy.yml, or empty. */
  settings: string
  maximum: string
}

/** What the agent needs to get this job's policy. */
export interface Setup extends Release {
  /** What the workflow's guard job got for this job, or empty, and the job's own numbers. */
  ticket: string
  check_run_id: string
  run_attempt: string
  /** The job's own identity token. Empty if it has a ticket, or can't have a token. */
  token: string
  /** Why GitHub gave no token, although the job may have one. */
  error: string
  /** The repository as owner/name, and the job's own token for GitHub. */
  repository: string
  github_token: string
  /** The commit that the workflow is from. */
  commit: string
  /** The workflow, as in the identity token, and this job's ID in it. */
  workflow_ref: string
  job: string
  /** The folder on the VM that this job builds in. */
  workspace: string
}

export interface Alert {
  name: string
  high: boolean
  steps: number[]
  program: string
  detail?: string
}

export interface Report {
  steps: { index: number; name: string }[]
  connections: { blocked?: boolean }[]
  lookups: { blocked?: boolean }[]
  requests: { blocked: boolean }[]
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

/** Marks this job as failed. */
export function fail(message: string): void {
  process.stdout.write(`::error title=ci-guard::${escapeData(message)}\n`)
  process.exitCode = 1
}

/** Prints text from the job, which must not be read as a workflow command. */
export function info(message: string): void {
  process.stdout.write(message.replace(/[\r\n]+/g, ' ').replace(/^\s*(::|##\[)/, ' $1').replace(/::/g, ': :') + '\n')
}

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/** Describes the policy for the log. */
export function describePolicy(policy: Policy | null): string {
  if (!policy) return ''
  const entry = policy.entry ? ` with the entry ${policy.entry}` : ''
  return ` Policy: ${policy.name || 'strict default'}${entry}, ${policy.mode} mode.${policy.reason ? ` ${policy.reason}` : ''}`
}

/** Reads the files that say which policies apply. They ship with this action, so a workflow can't choose them. */
export async function readRelease(dist: string): Promise<Release> {
  const read = (name: string): Promise<string> => fs.readFile(path.join(dist, '..', name), 'utf8')
  const optional = (name: string): Promise<string> =>
    read(name).catch((e: NodeJS.ErrnoException) => {
      if (e.code === 'ENOENT') return ''
      throw e
    })
  const { server, standalone = false, github_firewall = false } = JSON.parse(await read('config.json')) as Record<string, unknown>
  if (typeof server !== 'string') throw new Error('config.json has no server')
  if (typeof standalone !== 'boolean') throw new Error('standalone in config.json must be true or false')
  if (typeof github_firewall !== 'boolean') throw new Error('github_firewall in config.json must be true or false')
  if (server && standalone) throw new Error('config.json has both a server and standalone: true')
  const maximum = standalone ? await optional('maximum-policy.yml') : ''
  if (standalone && !maximum) throw new Error('standalone mode needs maximum-policy.yml beside config.json')
  return { server, standalone, github_firewall, settings: await optional('settings.yml'), maximum }
}

/** Reports whether every job must have a policy. Otherwise only the repository's own applies, if it has one. */
export function expectsPolicy(release: Release): boolean {
  return release.server !== '' || release.standalone
}

/** Collects what the agent needs, with a ticket or a token that says to the policy server which job this is. */
export async function getSetup(release: Release, env = process.env, wait = 1000): Promise<Setup> {
  const setup: Setup = {
    ...release,
    ticket: release.server ? (env['INPUT_TICKET'] ?? '') : '',
    check_run_id: env['INPUT_CHECK-RUN-ID'] ?? '',
    run_attempt: env['GITHUB_RUN_ATTEMPT'] ?? '',
    token: '',
    error: '',
    repository: env['GITHUB_REPOSITORY'] ?? '',
    github_token: env['INPUT_GITHUB-TOKEN'] ?? '',
    commit: env['GITHUB_WORKFLOW_SHA'] ?? '',
    // No step has run yet, and none can change the variables that begin with GITHUB_.
    workflow_ref: env['GITHUB_WORKFLOW_REF'] ?? '',
    job: env['GITHUB_JOB'] ?? '',
    workspace: env['GITHUB_WORKSPACE'] ?? '',
  }
  // The runner has printed it by now, but no later step has to.
  if (setup.ticket) process.stdout.write(`::add-mask::${escapeData(setup.ticket)}\n`)
  const url = env['ACTIONS_ID_TOKEN_REQUEST_URL']
  const secret = env['ACTIONS_ID_TOKEN_REQUEST_TOKEN']
  if (!release.server || setup.ticket || !url || !secret) return setup
  for (let i = 0; i < 4; i++) {
    if (i > 0) await new Promise(resolve => setTimeout(resolve, wait * 2 ** (i - 1)))
    try {
      const res = await fetch(`${url}&audience=${encodeURIComponent(release.server)}`, {
        headers: { Authorization: `Bearer ${secret}`, Accept: 'application/json; api-version=2.0' },
        signal: AbortSignal.timeout(15_000),
      })
      if (!res.ok) throw new Error(`GitHub returned status ${res.status}`)
      const { value } = (await res.json()) as { value?: unknown }
      if (typeof value !== 'string' || value === '') throw new Error("GitHub's answer has no token")
      process.stdout.write(`::add-mask::${escapeData(value)}\n`)
      return { ...setup, token: value, error: '' }
    } catch (e) {
      setup.error = `GitHub gave no identity token (${errorMessage(e)})`
    }
  }
  return setup
}

/** Sets variables and folders with programs for later steps. */
export async function exportVariables(env: Record<string, string>, folders: string[] = []): Promise<void> {
  const pathFile = process.env['GITHUB_PATH']
  if (pathFile) await fs.appendFile(pathFile, folders.map(f => f + '\n').join(''))
  const file = process.env['GITHUB_ENV']
  if (!file) return
  for (const [name, value] of Object.entries(env)) {
    if (/[\r\n=]/.test(name) || /[\r\n]/.test(value)) throw new Error(`the variable ${name} can't be set`)
    await fs.appendFile(file, `${name}=${value}\n`)
  }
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
  // In enforce mode, the agent gives its socket to the job's container.
  return (await inContainer()) && !(await exists(agentSocket)) ? getFromHost(resource) : get(resource)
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
  if (arch !== 'x64') return `${arch} runners aren't supported`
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
export async function install(dist: string, setup: Setup): Promise<Health> {
  const dir = await fs.mkdtemp(path.join(process.env['RUNNER_TEMP'] || os.tmpdir(), 'ci-guard-'))
  try {
    const contained = await inContainer()
    const agent = await unpackAgent(dist, dir)
    const workspace = contained && setup.workspace ? await onHost(setup.workspace) : setup.workspace
    // An argument would be visible to every process.
    const file = path.join(dir, 'setup.json')
    await fs.writeFile(file, JSON.stringify({ ...setup, workspace }), { mode: 0o600 })
    return JSON.parse(await (contained ? installOnHost(agent, file) : installWithSudo(agent, file))) as Health
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
}

function installWithSudo(agent: string, setup: string): Promise<string> {
  const args = ['-n', agent, 'install', '--setup', setup]
  return new Promise((resolve, reject) => {
    execFile('sudo', args, { timeout: setupLimit }, (err, stdout, stderr) => {
      if (err?.killed) reject(new Error(`the setup took more than ${setupLimit / 60_000} minutes`))
      else if (err) reject(new Error(stderr.trim() || err.message))
      else resolve(stdout)
    })
  })
}

/** Adds to this job's summary page. */
export async function writeSummary(markdown: string): Promise<void> {
  const file = process.env['GITHUB_STEP_SUMMARY']
  if (file) await fs.appendFile(file, markdown + '\n')
}

/** Counts what the policy or the blocklist stopped. */
export function countBlocked(report: Report): number {
  return [...report.connections, ...report.lookups, ...report.requests].filter(x => x.blocked).length
}

/** Describes the alerts worth a warning on the run page, one per kind and step. */
export function alertWarnings(report: Report): string[] {
  const lines = new Set<string>()
  for (const a of report.alerts) {
    if (!a.high) continue
    const steps = a.steps.map(i => report.steps[i]?.name ?? 'unknown').join(' or ')
    // ci-guard can't tell who stopped it.
    const cause = a.program ? ` by ${path.basename(a.program)}` : a.detail ? `, because ${a.detail}` : ''
    lines.add(`${a.name}${cause}${steps ? ` in step ${steps}` : ''}`)
  }
  // GitHub shows at most ten warnings from a step.
  return [...lines].slice(0, 9)
}
