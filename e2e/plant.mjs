// Sends secrets in every place that monitoring could record them. check.mjs
// then looks for them. They are made up here, so GitHub doesn't mask them.
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'

const url = 'https://example.com/planted'
const plant = {
  header: s => ['curl', '-H', `X-Planted: ${s}`, url],
  auth: s => ['curl', '-H', `Authorization: Bearer ${s}`, url],
  user: s => ['curl', '-u', `me:${s}`, url],
  body: s => ['curl', '-d', s, url],
  query: s => ['curl', `${url}?q=${s}`],
  path: s => ['curl', `${url}/${s}`],
  argument: s => ['python3', '-c', 'import urllib.request as r; r.urlopen("https://example.com")', s],
  script: s => ['bash', '-c', `curl -sS -o /dev/null "https://example.com/?x=${s}"; true`],
  environment: s => ['env', `PLANTED=${s}`, 'curl', url],
}
const secrets = {}
for (const [place, command] of Object.entries(plant)) {
  secrets[place] = place === 'user' ? `pw${randomBytes(3).toString('hex')}` : randomBytes(24).toString('base64url')
  const [program, ...args] = command(secrets[place])
  if (program === 'curl') args.unshift('-sS', '-o', '/dev/null')
  execFileSync(program, args, { stdio: 'inherit' })
}
writeFileSync('/tmp/planted.json', JSON.stringify(secrets))
