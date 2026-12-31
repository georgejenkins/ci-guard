// Asks the policy server for this job's policy with a real identity token.
import { generateKeyPairSync } from 'node:crypto'
import assert from 'node:assert/strict'

const audience = 'https://policy.example.com'

async function token(audience) {
  const res = await fetch(`${process.env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${encodeURIComponent(audience)}`, {
    headers: { Authorization: `Bearer ${process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
  })
  assert.equal(res.status, 200)
  const { value } = await res.json()
  console.log(`::add-mask::${value}`)
  return value
}

const newKey = () => generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')

async function bind(token, key, job = process.env.GITHUB_JOB) {
  const res = await fetch('http://127.0.0.1:8080/v1/bind', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Ci-Guard-Job': job },
    body: JSON.stringify({ key }),
  })
  return { status: res.status, body: await res.json() }
}

const mine = await token(audience)
const claims = JSON.parse(Buffer.from(mine.split('.')[1], 'base64url').toString())
delete claims.jti
console.log(claims)
assert.equal(claims.check_run_id, process.env.CHECK_RUN_ID)

const key = newKey()
// The policy is for one job. An agent that doesn't say which one it is in gets nothing.
assert.equal((await bind(mine, key, '')).status, 426)
const first = await bind(mine, key)
console.log(first)
assert.equal(first.status, 200)
assert.equal(first.body.name, 'e2e.yml')
assert.equal(first.body.key, key)
assert.deepEqual(first.body.policy.dns, ['registry.npmjs.org'])

// A second request can't change the policy, even with a new token and key, or as another job.
assert.deepEqual(await bind(await token(audience), newKey()), first)
assert.deepEqual(await bind(await token(audience), newKey(), 'other'), first)
// A token made for another service is refused.
assert.equal((await bind(await token('https://other.example.com'), newKey())).status, 401)
const [header, , signature] = mine.split('.')
const changed = Buffer.from(JSON.stringify({ ...claims, run_attempt: '99' })).toString('base64url')
assert.equal((await bind(`${header}.${changed}.${signature}`, newKey())).status, 401)
console.log('all checks passed')
