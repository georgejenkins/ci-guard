// Compares the agent's report with what the workflow's earlier steps did.
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import http from 'node:http'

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
  `${stepsOf(x)} | ${x.source}/${x.method} | ${x.image ?? ''} | ${x.program} ${x.args ?? ''} | ${x.name ?? `${x.protocol} ${x.address}:${x.port}`} x${x.count}`

console.log(report.steps.map(s => `${s.index} ${s.start} ${s.name}`).join('\n'))
console.log(report.connections.map(short).join('\n'))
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
      (want.address === undefined || c.address === want.address) &&
      (want.image === undefined || (c.image ?? '').includes(want.image)),
  )
  check(name, ok, `want ${JSON.stringify(want)}\nin that step:\n${inStep.map(short).join('\n')}`)
}
connection('direct connection', { step: 'Direct connection', source: 'step', method: 'process', program: '/curl', port: 443 })
const left = { step: 'Leave processes running', source: 'step', method: 'process' }
connection('process left running, started by nohup', { ...left, program: '/curl', port: 443 })
connection('process left running, started by a subshell', { ...left, program: '/curl', port: 80 })
connection('process left running, daemon', { ...left, program: '/python3', port: 443 })
connection('unconnected UDP', { step: 'UDP without connect', source: 'step', method: 'process', program: '', port: 9999, protocol: 'udp', address: '192.0.2.7' })
connection('container', { step: 'Container', source: 'container', method: 'client', program: '', port: 80, image: 'alpine' })
connection('image pull', { step: 'Container', source: 'docker', method: 'client', program: '', port: 443 })
connection('image build', { step: 'Image build', source: 'docker', method: 'client', program: '', port: 80 })
connection('docker exec', { step: 'Exec in a service container', source: 'container', method: 'client', program: '', port: 80, image: 'nginx' })

const alerts = report.alerts.map(short).join('\n')
const alert = (name, step) => check(name, report.alerts.some(a => a.name === name && stepsOf(a) === step), alerts)
alert('runner-memory-access', 'Runner memory')
alert('raw-socket', 'Raw socket')
alert('credential-access', 'Credential file')
check('no unexpected high alerts', report.alerts.every(a => !a.high || stepsOf(a) === 'Runner memory'), alerts)

const planted = Object.entries(JSON.parse(readFileSync('/tmp/planted.json', 'utf8')))
const sudo = (...args) => execFileSync('sudo', args, { encoding: 'latin1', maxBuffer: 64 << 20 })
const journal = sudo('journalctl', '--unit=ci-guard-agent', '--no-pager', '--output=cat')
const files = sudo('find', '/run/ci-guard', '/opt/ci-guard', '-type', 'f', '!', '-name', '*.o', '-size', '-1M', '-exec', 'cat', '{}', '+')
for (const [place, { secret, port }] of planted) {
  const recorded = report.connections.filter(c => c.port === port && stepsOf(c) === 'Planted secrets')
  check(`request with a secret in ${place} is in the report`, recorded.length > 0)
  for (const [where, data] of Object.entries({ report: raw, summary, journal, files })) {
    check(`secret in ${place} is not in the ${where}`, !data.includes(secret), secret)
  }
}

check('nothing known to be missing', report.gaps.length === 0, report.gaps.join('\n'))
check('all steps are listed', report.steps.length >= 14, JSON.stringify(report.steps))
if (failed) {
  console.log(journal.split('\n').slice(-60).join('\n'))
  process.exit(1)
}
