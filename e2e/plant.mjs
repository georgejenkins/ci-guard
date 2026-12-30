// Sends secrets in every place that monitoring could record them. check.mjs
// then looks for them. They are made up here, so GitHub doesn't mask them.
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'

const plant = {
  header: (url, s) => ['curl', '-H', `X-Planted: ${s}`, url],
  auth: (url, s) => ['curl', '-H', `Authorization: Bearer ${s}`, url],
  user: (url, s) => ['curl', '-u', `me:${s}`, url],
  body: (url, s) => ['curl', '-d', s, url],
  query: (url, s) => ['curl', `${url}?q=${s}`],
  path: (url, s) => ['curl', `${url}/${s}`],
  argument: (url, s) => ['python3', '-c', `import urllib.request as r; r.urlopen("${url}", timeout=1)`, s],
  script: (url, s) => ['bash', '-c', `curl -sS -m 1 -o /dev/null "${url}?x=${s}"; true`],
  environment: (url, s) => ['env', `PLANTED=${s}`, 'curl', '-m', '1', url],
}
const secrets = {}
for (const [i, [place, command]] of Object.entries(plant).entries()) {
  const secret = place === 'user' ? `pw${randomBytes(3).toString('hex')}` : randomBytes(24).toString('base64url')
  // A port for each gives each its own line in the report. Nothing listens
  // there, so the requests fail, but the connection attempts are recorded.
  const port = 8101 + i
  secrets[place] = { secret, port }
  const [program, ...args] = command(`http://example.com:${port}/planted`, secret)
  if (program === 'curl') args.unshift('-sS', '-m', '1', '-o', '/dev/null')
  spawnSync(program, args, { stdio: 'ignore' })
}
writeFileSync('/tmp/planted.json', JSON.stringify(secrets))
