const { Client } = require('pg')

async function main() {
  const db = new Client({ connectionString: process.env.DATABASE_URL })
  await db.connect()
  const { rows } = await db.query('select 1 as one')
  await db.end()
  if (rows[0].one !== 1) throw new Error('not one')
}
main().catch(e => (console.error(e), process.exit(1)))
