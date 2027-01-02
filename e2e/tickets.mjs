// Checks a job that got its policy with a ticket, and what else the ticket can do.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { readFileSync } from 'node:fs'

const { CHECK_RUN_ID, GITHUB_RUN_ATTEMPT, RUNNER_TEMP } = process.env
const tickets = JSON.parse(process.env.TICKETS)

// No step of this job can have an identity.
assert.equal(process.env.ACTIONS_ID_TOKEN_REQUEST_URL, undefined)

const report = JSON.parse(execFileSync('curl', ['-sS', '--fail', '--unix-socket', '/run/ci-guard/agent.sock', 'http://agent/report'], { encoding: 'utf8' }))
console.log(report.policy)
assert.equal(report.policy.name, 'policy.yml')
assert.equal(report.policy.mode, 'monitor')

const binding = JSON.parse(readFileSync(`${RUNNER_TEMP}/data/bindings/${CHECK_RUN_ID}-${GITHUB_RUN_ATTEMPT}.json`, 'utf8'))
console.log(binding.identity)
assert.equal(binding.job_id, 'guarded')
assert.equal(binding.ticket, true)
assert.equal(binding.identity.workflow_ref, process.env.GITHUB_WORKFLOW_REF)
assert.equal(binding.identity.run_id, process.env.GITHUB_RUN_ID)

// Any step can read the tickets, but the agent was there first.
const newKey = () => generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')
async function bind(ticket, job, check_run_id = CHECK_RUN_ID) {
  const res = await fetch('http://127.0.0.1:8080/v1/bind', {
    method: 'POST',
    headers: { Authorization: `Ticket ${ticket}`, 'Ci-Guard-Job': job },
    body: JSON.stringify({ key: newKey(), check_run_id, run_attempt: GITHUB_RUN_ATTEMPT }),
  })
  const { error } = await res.json()
  console.log(res.status, error)
  return res.status
}
assert.equal(await bind(tickets.guarded, 'guarded'), 409)
assert.equal(await bind(tickets.report, 'report'), 409)
assert.equal(await bind(tickets.report, 'guarded'), 403)
assert.equal(await bind(`${tickets.report}x`, 'report'), 401)
// GitHub knows no such job in this run.
assert.equal(await bind(tickets.report, 'report', '1'), 503)

const log = readFileSync(`${RUNNER_TEMP}/server.log`, 'utf8')
assert.equal(log.split('"alert":"ticket-reused"').length, 2)
for (const ticket of Object.values(tickets)) assert(!log.includes(ticket))
console.log('all checks passed')
