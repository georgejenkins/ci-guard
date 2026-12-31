// Checks what the policy server keeps about a job, and that an alert can stop
// one. Usage: node events.mjs PART
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, openSync, readFileSync, writeFileSync } from 'node:fs'
import { setTimeout as sleep } from 'node:timers/promises'

const temp = process.env.RUNNER_TEMP
const data = `${temp}/data`
let failed = 0
function check(name, ok, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}`)
  if (ok) return
  failed++
  console.log(`::error title=${name}::${String(detail).slice(0, 3000).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}`)
}
const bash = command => {
  const r = spawnSync('bash', ['-c', command], { encoding: 'utf8', timeout: 60_000 })
  return { code: r.status ?? 'timeout', output: r.stdout + r.stderr }
}
// Waits until something is true.
async function until(seconds, f) {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(500)) if (f()) return true
  return f()
}
const curl = args => bash(`curl -sS -m 10 -o /dev/null -w '%{http_code}' ${args}`).output

const parts = {
  // Gives this workflow a baseline of five runs that used the given hosts and
  // started bash and curl.
  seed(...hosts) {
    const { REPOSITORY_ID: id, WORKFLOW_REF: workflow } = process.env
    const now = new Date().toISOString()
    const baseline = {
      repository_id: id,
      workflow_ref: workflow,
      runs: Object.fromEntries([1, 2, 3, 4, 5].map(n => [String(n), now])),
      program_runs: Object.fromEntries([1, 2, 3, 4, 5].map(n => [String(n), now])),
      programs: Object.fromEntries(['/usr/bin/bash', '/usr/bin/curl'].map(p => [p, { run: '1', last: now }])),
      destinations: Object.fromEntries(hosts.map(h => [h, { run: '1', last: now }])),
    }
    mkdirSync(`${data}/baselines`, { recursive: true, mode: 0o700 })
    const name = createHash('sha256').update(`${id}\n${workflow}`).digest('hex').slice(0, 32)
    writeFileSync(`${data}/baselines/${name}.json`, JSON.stringify(baseline))
  },

  // Uses the network, with secrets that must not be kept.
  use() {
    check('a host that earlier runs used', curl(`'https://example.com/?q=plantedSecret1' -H 'Authorization: Bearer plantedSecret2'`) === '200')
    check('one that they did not', curl(`'https://example.org/?q=plantedSecret3' -H 'X-Key: plantedSecret4' -u user:plantedSecret5`) === '200')
    check('a body', curl(`https://example.org/ -d plantedSecret6 --oauth2-bearer plantedSecret7`) === '403')
    check('one that is blocked', curl('https://example.net/').startsWith('000'))
    // The same program with another random name in its path each time.
    const { code, output } = bash('for i in 1 2 3; do d=$(mktemp -d); cp /usr/bin/hostname "$d/made"; "$d/made" -s; done && docker run --rm alpine:3 id -u')
    check('new programs', code === 0, output)
  },

  // The policy server is down for a while. Running jobs don't notice.
  async outage() {
    const pid = execFileSync('pgrep', ['-x', 'server'], { encoding: 'utf8' }).trim()
    process.kill(Number(pid))
    await sleep(2000)
    check('the network works without the policy server', curl('https://example.com/during') === '404' || curl('https://example.com/') === '200')
    await sleep(15_000)
    const log = openSync(`${temp}/server.log`, 'a')
    spawn(`${temp}/run-server`, { detached: true, stdio: ['ignore', log, log], cwd: temp }).unref()
    await sleep(2000)
    check('the server is back', curl('https://localhost:8443/healthz') === '200')
  },

  // Usage: node events.mjs stored TIME, after the action's post hook, which
  // began at that time, in milliseconds.
  stored(began) {
    const report = JSON.parse(readFileSync(`${temp}/report.json`, 'utf8'))
    const lines = execFileSync(`${temp}/ci-guard`, ['events', '--data', data], { encoding: 'utf8', maxBuffer: 1 << 28 })
      .split('\n')
      .filter(l => l)
      .map(l => JSON.parse(l))
    const kinds = ['connection', 'request', 'lookup', 'program', 'alert', 'step']
    const of = kind => lines.filter(l => l[kind])
    // The report is newer than the last upload, so it can have more.
    const missing = kinds.flatMap(kind => {
      const stored = new Set(of(kind).map(l => l[kind].first ?? l[kind].index))
      const list = report[kind === 'step' ? 'steps' : `${kind}s`]
      return list.filter(e => (e.first ? Date.parse(e.first) < Number(began) : true) && !stored.has(e.first ?? e.index)).map(e => ({ kind, ...e }))
    })
    check('every event of the report', kinds.every(k => of(k).length > 0) && missing.length === 0, JSON.stringify(missing))
    check('they say which job and step', of('connection').some(l => l.connection.hosts?.includes('example.com') && l.repository === process.env.GITHUB_REPOSITORY && l.run_id === process.env.GITHUB_RUN_ID && l.step_names?.includes('Use the network')), JSON.stringify(of('connection')))
    check('nothing is missing', of('gap').length === 0 && report.gaps.length === 0, JSON.stringify([of('gap'), report.gaps]))
    const secret = spawnSync('grep', ['-rlE', 'plantedSecret', data, `${temp}/server.log`], { encoding: 'utf8' })
    check('no secrets', secret.status === 1, secret.stdout + secret.stderr)

    const fresh = report.alerts.filter(a => a.name === 'new-destination')
    check('the new destination', fresh.some(a => a.detail === 'example.org' && a.program.endsWith('/curl')) && !fresh.some(a => a.detail === 'example.com'), JSON.stringify(fresh))
    const log = readFileSync(`${temp}/server.log`, 'utf8')
    check('the server knows it too', log.includes('"alert":"new-destination"') && log.includes('"detail":"example.org"'), log)

    const step = name => report.steps.find(s => s.name === name)?.index
    const started = report.programs.filter(p => p.steps.includes(step('Use the network')))
    console.log(started.map(p => `${p.container ? 'container: ' : ''}${p.started_by} started ${p.program} ×${p.count}`).join('\n'))
    const made = started.find(p => p.program === '/tmp/tmp.*/made')
    check('the programs of a step', made?.count === 3 && made.source === 'step' && made.method === 'process' && made.started_by === '/usr/bin/bash', JSON.stringify(started))
    check('those of a container', started.some(p => p.source === 'container' && p.program === '/bin/busybox' && p.image === 'alpine:3'))
    const many = report.programs.filter(p => p.steps.includes(step('Many programs')) && /\/(gnu)?true$/.test(p.program))
    check('none of 5,000 is missing', many.length === 1 && many[0].count === 5000 && many[0].started_by.endsWith('/xargs'), JSON.stringify(many))
    check('and nothing about their arguments', report.programs.every(p => !p.args))
    check('nor of the setup', !report.programs.some(p => p.started_by.endsWith('/ci-guard-agent')))
    const news = report.alerts.filter(a => a.name === 'new-program')
    const isNew = path => news.some(a => a.detail === path)
    console.log(news.map(a => `${a.detail} by ${a.chain.join(' › ')}`).join('\n'))
    check("not the runner's own Node.js", news.every(a => !a.detail.includes('/externals/')), JSON.stringify(news))
    check('the new programs', news.some(a => a.detail === '/tmp/tmp.*/made' && a.chain.join(' › ') === 'bash › node › bash › made') && isNew('/bin/busybox') && !isNew('/usr/bin/curl') && !isNew('/usr/bin/bash'), JSON.stringify(news))
    check('the server knows them too', log.includes('"alert":"new-program"') && log.includes('"detail":"/tmp/tmp.*/made"'))

    const usual = ['new-destination', 'new-program', 'source-changed']
    const other = report.alerts.filter(a => !usual.includes(a.name))
    check('no other alerts', other.length === 0, JSON.stringify(other))

    const changes = report.alerts.filter(a => a.name === 'source-changed')
    console.log(changes.map(a => `${a.detail} by ${a.program} in ${a.steps.map(i => report.steps.find(s => s.index === i)?.name)}${a.container ? ' (container)' : ''}`).join('\n'))
    check('a file that changed right after the checkout', changes.some(a => a.detail === 'app/CHANGELOG.md'), JSON.stringify(changes))
    const by = (detail, program, container = false) => changes.some(a => a.detail === detail && program.test(a.program) && Boolean(a.container) === container)
    check('a file that a step appended to', by('app/README.md', /\/bash$/), JSON.stringify(changes))
    check('a file that sed replaced', by('app/package.json', /\/sed$/))
    check('a deleted file', by('app/LICENSE', /\/rm$/))
    check('a moved folder', by('app/src/', /\/mv$/))
    check('a file that a container changed', by('app/action.yml', /\/(busybox|sh)$/, true))
    check('git in a later step', by('app/LICENSE', /\/git$/))
    check('nothing else', changes.every(a => ['app/CHANGELOG.md', 'app/README.md', 'app/package.json', 'app/LICENSE', 'app/src/', 'app/action.yml'].includes(a.detail)))

    const args = ['suggest', '--data', data, '--repository-id', process.env.REPOSITORY_ID, '--workflow-ref', process.env.WORKFLOW_REF]
    const suggested = execFileSync(`${temp}/ci-guard`, args, { encoding: 'utf8' })
    console.log(suggested)
    check('a suggested policy', /^ {2}- example\.com #/m.test(suggested) && /- host: example\.org #.*\n +methods: \[GET\]\n +paths:\n +- "\/"\n/.test(suggested) && !/^ .*example\.net/m.test(suggested), suggested)

    writeFileSync(`${temp}/suggested.yml`, execFileSync(`${temp}/ci-guard`, [...args, '--programs'], { encoding: 'utf8' }))
    const programs = readFileSync(`${temp}/suggested.yml`, 'utf8').replace(/^[^]*\nprograms:\n/, '')
    console.log(programs)
    const { code, output } = bash(`"${temp}/ci-guard" validate --central "${temp}/suggested.yml"`)
    check('a list of programs', code === 0 && ['"/usr/bin/bash" # in .*Use the network', '"/tmp/tmp\\.\\*" # ', '"/usr/local/bin/node" # '].every(p => new RegExp(`^ {4}- ${p}`, 'm').test(programs)) && !/busybox|externals/.test(programs), output)
  },

  // Leaves processes behind that the alert has to end too.
  leave() {
    for (const args of [['sleep', '1001'], ['setsid', 'sleep', '1002']]) spawn(args[0], args.slice(1), { detached: true, stdio: 'ignore' }).unref()
    const { code, output } = bash('docker run -d --name left alpine:3 sleep 1003')
    check('a container', code === 0, output)
    check('the network', curl('https://example.com/') === '200')
  },

  // After a step that read the runner's memory.
  async stopped() {
    check('the step was stopped', !existsSync(`${temp}/survived`))
    const { output } = bash('pgrep -af "^sleep 100"')
    check('what earlier steps left behind too', output === '', output)
    const health = JSON.parse(bash('curl -sS --unix-socket /run/ci-guard/agent.sock http://agent/health').output)
    check('the agent says why', health.stopped === 'runner-memory-access' && health.problems.some(p => p.startsWith('ci-guard stopped this job')), JSON.stringify(health))
    check('the network is closed', curl('https://example.com/').startsWith('000'))
    // The gateway starts again with less.
    check('what the runner needs is open', await until(10, () => curl('https://api.github.com/repos/actions/checkout -H "Authorization: Bearer $TOKEN"') === '200'))
    check('the network stays closed', curl('https://example.com/').startsWith('000'))
    const log = () => readFileSync(`${temp}/server.log`, 'utf8')
    check('the server knows', await until(10, () => log().includes('"alert":"runner-memory-access"')), log())
  },
}

const [part, ...args] = process.argv.slice(2)
await parts[part](...args)
process.exit(failed ? 1 : 0)
