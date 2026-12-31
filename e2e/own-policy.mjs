// Checks that this repository's own policy applies without a policy server.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'

const health = JSON.parse(execFileSync('curl', ['-sS', '--unix-socket', '/run/ci-guard/agent.sock', 'http://agent/health'], { encoding: 'utf8' }))
console.log(health)
assert.equal(health.state, 'ready')
const works = (...command) => spawnSync(command[0], command.slice(1), { encoding: 'utf8', timeout: 30_000 }).status === 0
const reaches = (url, ...more) => works('curl', '-fsS', '-m', '10', '-o', '/dev/null', ...more, url)

const file = await fetch(`https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/contents/.github/ci-policy.yml?ref=claude/github-actions-egress-control-65keke`, {
  headers: { Authorization: `Bearer ${process.env.TOKEN}` },
})
if (file.status === 404) {
  console.log('The default branch has no policy file, so nothing may be blocked.')
  assert.equal(health.policy, null)
  assert.equal(health.enforced, false)
  assert.ok(reaches('https://registry.npmjs.org'))
  assert.ok(works('sudo', '-n', 'true'))
  process.exit()
}
assert.equal(file.status, 200)
assert.equal(health.policy.name, '.github/ci-policy.yml')
assert.equal(health.policy.entry, 'e2e.yml/own-policy')
assert.equal(health.policy.mode, 'enforce')
assert.equal(health.enforced, true)
// The job's entry has its own list of hosts,
assert.ok(reaches('https://example.com/'))
assert.ok(!reaches('https://example.com/', '-X', 'POST'))
assert.ok(!reaches('https://registry.npmjs.org'))
assert.ok(!reaches('https://example.org'))
// and the rest of the file says that it can't become root or use Docker.
assert.ok(!works('sudo', '-n', 'true'))
assert.ok(!works('docker', 'ps'))
console.log('all checks passed')
