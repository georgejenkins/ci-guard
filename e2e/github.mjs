// Stands in for GitHub's API, for a policy server with a GitHub App. A test can't
// have an App, so the server gets the job's own token where it asks for the App's.
// The other answers are GitHub's.
import * as http from 'node:http'

const own = url => {
  if (url.endsWith('/installation')) return [200, { id: 1 }]
  if (url === '/app/installations/1/access_tokens') return [201, { token: process.env.TOKEN, expires_at: new Date(Date.now() + 3600_000) }]
  // This repository's own policy isn't part of these tests.
  if (url.includes('/contents/.github/ci-policy.yml')) return [404, {}]
}

http.createServer(async (req, res) => {
  const answer = own(req.url)
  if (answer) {
    res.writeHead(answer[0], { 'Content-Type': 'application/json' }).end(JSON.stringify(answer[1]))
    return
  }
  try {
    const { accept, authorization } = req.headers
    const real = await fetch(`https://api.github.com${req.url}`, { headers: { accept, authorization, 'User-Agent': 'ci-guard-e2e' } })
    console.log(req.method, req.url, real.status)
    res.writeHead(real.status).end(Buffer.from(await real.arrayBuffer()))
  } catch (e) {
    console.log(req.method, req.url, e)
    res.writeHead(502).end()
  }
}).listen(8081, '127.0.0.1')
