// A program with its own list of certificates. Its first connection fails, and
// the second has to work.
import https from 'node:https'
import { rootCertificates as ca } from 'node:tls'

const get = () =>
  new Promise(resolve => {
    https.get('https://www.eff.org/', { ca, agent: false }, r => resolve(r.resume().statusCode)).on('error', e => resolve(e.code))
  })
const first = await get()
const second = await get()
console.log(first, second)
process.exit(typeof first === 'string' && typeof second === 'number' ? 0 : 1)
