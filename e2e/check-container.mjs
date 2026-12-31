// Checks the report of a job that runs in a container, as the post hook reads it.
import { createRequire } from 'node:module'

const { read } = createRequire(import.meta.url)('../dist/lib.js')
const report = JSON.parse(await read('/report'))
const stepsOf = x => x.steps.map(i => report.steps[i].name).join(' or ')
for (const c of report.connections) {
  console.log(`${stepsOf(c)} | ${c.source}/${c.method} | ${c.image ?? ''} | ${c.program} ${c.args ?? ''} | ${c.protocol} ${c.address}:${c.port} ${c.hosts} x${c.count}`)
}
const found = report.connections.some(
  c => stepsOf(c) === 'Connect from the job container' && c.source === 'container' && c.method === 'client' && c.port === 443 && c.program.endsWith('/node') && c.hosts.includes('example.com'),
)
if (!found) {
  console.log('::error::the connection from the job container is missing, in the wrong step or without its name')
  process.exit(1)
}
const alerts = report.alerts.map(a => `${stepsOf(a)}: ${a.name} by ${a.program}: ${a.detail ?? ''}`)
console.log(alerts.join('\n'))
const risky = report.alerts.filter(a => a.name === 'risky-setting')
if (
  report.alerts.length !== 2 ||
  !risky.some(a => stepsOf(a) === 'Settings' && a.detail === 'GITHUB_ENV sets GIT_SSH_COMMAND') ||
  !risky.some(a => stepsOf(a) === 'Settings' && a.detail.endsWith('/_temp/tools replaces unzip'))
) {
  console.log(`::error::other alerts than those for the two settings: ${alerts.join(', ')}`)
  process.exit(1)
}
if (report.gaps.length > 0) {
  console.log(`::error::the report is incomplete: ${report.gaps.join(' ')}`)
  process.exit(1)
}
