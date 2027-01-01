// Compares the agent's report with what the workflow's earlier steps did.
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import http from 'node:http'
import { homedir } from 'node:os'

const get = path =>
  new Promise((resolve, reject) => {
    http
      .get({ socketPath: '/run/ci-guard/agent.sock', path }, res => {
        let body = ''
        res.setEncoding('utf8').on('data', d => (body += d)).on('end', () => resolve(body))
      })
      .on('error', reject)
  })

let failed = 0
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}`)
  if (!ok) {
    failed++
    console.log(`::error title=${name}::${String(detail).slice(0, 3000).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}`)
  }
}

const raw = await get('/report')
const summary = await get('/summary')
const report = JSON.parse(raw)
const stepsOf = x => x.steps.map(i => report.steps[i].name).join(' or ')
const short = x =>
  `${stepsOf(x)} | ${x.source}/${x.method} | ${x.image ?? ''} | ${x.program} ${x.args ?? ''} | ` +
  `${x.name ?? `${x.protocol} ${x.address}:${x.port} ${x.hosts}`} ${x.types ? `${x.types} ${x.result}` : ''} x${x.count}`

console.log(report.steps.map(s => `${s.index} ${s.start} ${s.name}`).join('\n'))
console.log(report.connections.map(short).join('\n'))
console.log(report.lookups.filter(l => !/^n\d+\./.test(l.name)).map(short).join('\n'))
console.log(report.alerts.map(short).join('\n'))

const connection = (name, want) => {
  const inStep = report.connections.filter(c => stepsOf(c) === want.step)
  const ok = inStep.some(
    c =>
      c.source === want.source &&
      c.method === want.method &&
      c.program.includes(want.program) &&
      c.port === want.port &&
      c.protocol === (want.protocol ?? 'tcp') &&
      (want.host === undefined || c.hosts.includes(want.host)) &&
      (want.address === undefined || c.address === want.address) &&
      (want.image === undefined || (c.image ?? '').includes(want.image)),
  )
  check(name, ok, `want ${JSON.stringify(want)}\nin that step:\n${inStep.map(short).join('\n')}`)
}
connection('direct connection', { step: 'Direct connection', source: 'step', method: 'process', program: '/curl', port: 443, host: 'example.com' })
const left = { step: 'Leave processes running', source: 'step', method: 'process' }
connection('process left running, started by nohup', { ...left, program: '/curl', port: 443, host: 'example.org' })
connection('process left running, started by a subshell', { ...left, program: '/curl', port: 80 })
connection('process left running, daemon', { ...left, program: '/python3', port: 443, host: 'example.org' })
connection('unconnected UDP', { step: 'UDP without connect', source: 'step', method: 'process', program: '', port: 9999, protocol: 'udp', address: '192.0.2.7' })
connection('container', { step: 'Container', source: 'container', method: 'client', program: '', port: 80, image: 'alpine', host: 'example.net' })
const ownNetwork = { step: 'Container on its own network', source: 'container', method: 'client', program: '', image: 'alpine' }
connection('container on its own network', { ...ownNetwork, port: 80, host: 'example.org' })
connection('image pull', { step: 'Container', source: 'docker', method: 'client', program: '', port: 443 })
connection('image build', { step: 'Image build', source: 'docker', method: 'client', program: '', port: 80, host: 'example.com' })
connection('docker exec', { step: 'Exec in a service container', source: 'container', method: 'client', program: '', port: 80, image: 'nginx', host: 'example.com' })

const lookup = (name, want) => {
  const inStep = report.lookups.filter(l => stepsOf(l) === want.step)
  const ok = inStep.some(
    l =>
      l.name === want.name &&
      l.source === (want.source ?? 'step') &&
      l.program.includes(want.program) &&
      (want.type === undefined || l.types.includes(want.type)) &&
      (want.found === undefined || l.found === want.found),
  )
  check(name, ok, `want ${JSON.stringify(want)}\nin that step:\n${inStep.map(short).join('\n')}`)
}
lookup('lookup over TCP', { step: 'Names', name: 'over-tcp.example.org', program: '/dig', type: 'A' })
lookup('lookup of an HTTPS record gets none', { step: 'Names', name: 'example.org', program: '/dig', type: 'HTTPS', found: false })
lookup('lookup of a name that does not exist', { step: 'Names', name: 'missing.invalid', program: '/getent', found: false })
lookup('token in a name is hidden', { step: 'Names', name: '***.example.org', program: '/dig' })
lookup('lookup from a container on its own network', { ...ownNetwork, name: 'example.org' })
const many = report.lookups.filter(l => stepsOf(l) === 'Names' && /^n\d+\.example\.org$/.test(l.name))
check('200 lookups at the same time', many.length === 200, `${many.length} were matched to the step`)

// On some runners, this name leads to a proxy on the VM.
const api = report.lookups.find(l => stepsOf(l) === "GitHub's API" && l.name === 'api.github.com')
const proxied = summary.includes('- Connections to <code>api&#46;github&#46;com</code> are left out too')
if (api?.inside) check("the summary says that a connection to GitHub's API is left out", proxied, summary.slice(-3000))
else connection("GitHub's API", { step: "GitHub's API", source: 'step', method: 'process', program: '/curl', port: 443, host: 'api.github.com' })
check('the summary says so only if it is', proxied === Boolean(api?.inside), JSON.stringify(api))

const alerts = report.alerts.map(short).join('\n')
const alert = (name, step) => check(name, report.alerts.some(a => a.name === name && stepsOf(a) === step), alerts)
alert('runner-memory-access', 'Runner memory')
alert('raw-socket', 'Raw socket')
alert('kernel-module-load', 'Kernel module')
alert('credential-access', 'Credential file')
const inStep = (step, name) => report.alerts.filter(a => a.name === name && stepsOf(a) === step)
// The programs and details of a kind of alert in a step, and nothing else.
const exactly = (step, name, ...want) => {
  const got = inStep(step, name).map(a => `${a.container ? 'container ' : ''}${a.program.split('/').pop().replace('busybox', 'cat')}: ${a.detail ?? ''}`)
  check(`${name} in "${step}"`, got.sort().join('\n') === want.sort().join('\n'), `${got.join('\n')}\n\n${alerts}`)
}
exactly('Read tokens', 'credential-access', `cat: ${homedir()}/.npmrc`, `cat: ${process.env.RUNNER_TEMP}/git-credentials-e2e.config`, 'container cat: /root/.npmrc')
exactly('Environment of others', 'process-environment-access', 'cat: of the GitHub runner', 'container cat: ')
{
  const hidden = inStep('Hidden programs', 'hidden-program')
  const has = (detail, container = false) => hidden.some(a => detail.test(a.detail) && Boolean(a.container) === container && !a.blocked)
  check('hidden programs', has(/^it ran from memory$/) && has(/^its file was deleted: /) && has(/^the dynamic loader ran it$/), alerts)
  check('a hidden program in a container', has(/^it ran from memory$/, true), alerts)
  check('ldd is not one', !hidden.some(a => a.program.endsWith('/ldd')), alerts)
  check("the loader's version is not one", !hidden.some(a => a.program.endsWith('/env')), alerts)
}
const tools = `${process.env.RUNNER_TEMP}/tools`
exactly('Settings', 'risky-setting', 'tee: GITHUB_ENV sets GIT_SSH_COMMAND', `bash: ${tools} replaces unzip`)
check('a program that is added later', report.alerts.some(a => a.name === 'risky-setting' && a.detail === `${tools} replaces gpg`), alerts)
const usual = { 'Hidden programs': 'hidden-program', Settings: 'risky-setting', 'Read tokens': 'credential-access', 'Credential file': 'credential-access', 'Environment of others': 'process-environment-access' }
const news = ['hidden-program', 'risky-setting', 'credential-access', 'process-environment-access']
check(
  'nothing else is taken for one of these',
  report.alerts.every(a => !news.includes(a.name) || usual[stepsOf(a)] === a.name || a.detail === `${tools} replaces gpg`),
  alerts,
)
check('no unexpected high alerts', report.alerts.every(a => !a.high || ['Runner memory', 'Kernel module'].includes(stepsOf(a))), alerts)

const planted = Object.entries(JSON.parse(readFileSync('/tmp/planted.json', 'utf8')))
const sudo = (...args) => execFileSync('sudo', args, { encoding: 'latin1', maxBuffer: 64 << 20 })
const journal = sudo('journalctl', '--unit=ci-guard-agent', '--no-pager', '--output=cat')
const files = sudo('find', '/run/ci-guard', '/usr/lib/ci-guard', '-type', 'f', '!', '-name', '*.o', '-size', '-1M', '-exec', 'cat', '{}', '+')
for (const [place, { secret, port }] of planted) {
  const recorded = report.connections.filter(c => c.port === port && stepsOf(c) === 'Planted secrets')
  check(`request with a secret in ${place} is in the report`, recorded.length > 0)
  for (const [where, data] of Object.entries({ report: raw, summary, journal, files })) {
    check(`secret in ${place} is not in the ${where}`, !data.includes(secret), secret)
  }
}
for (const [where, data] of Object.entries({ report: raw, summary, journal, files })) {
  check(`token in a name is not in the ${where}`, !data.toLowerCase().includes('ghp_aaaa'))
}

for (const [where, data] of Object.entries({ report: raw, summary, journal, files })) {
  check(`planted settings are not in the ${where}`, !/plantedSetting|plantedToken/.test(data))
}

check('nothing known to be missing', report.gaps.length === 0, report.gaps.join('\n'))
check('all steps are listed', report.steps.length >= 16, JSON.stringify(report.steps))
if (failed) {
  console.log(journal.split('\n').slice(-60).join('\n'))
  process.exit(1)
}
