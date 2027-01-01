// Runs the steps in docs/examples from inside a job, and checks that the job
// summary then has the rows that the pages show for them.
// Usage: node examples.mjs run | check | list
// With READS=true, these are the examples that need tls_visibility, and the
// others without it.
import { spawnSync } from 'node:child_process'
import { globSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'

const temp = process.env.RUNNER_TEMP
const cells = row => row.split('|').slice(1, -1).map(c => c.trim())

// A table in the summary, or in a page: its rows, by the names of its columns.
function rowsOf(table) {
  const [head, , ...rows] = table.trim().split('\n').map(cells)
  return rows.map(r => Object.fromEntries(r.map((c, i) => [head[i], c])))
}

// An example is a step with nothing but a name and a script, and the table after
// it, with any others about the same step. What stands between them doesn't
// matter, unless it is another step.
const all = []
for (const file of globSync('docs/examples/*.md').sort()) {
  let step
  for (const [, yaml, table] of readFileSync(file, 'utf8').matchAll(/^```yaml\n(.*?)^```$|^((?:\|[^\n]*\n)+)/gms)) {
    if (yaml !== undefined) {
      const [, name, block, line] = /^- name: ([^\n]*)\n  run: (?:\|\n(.*)|([^\n]*)\n)$/s.exec(yaml) ?? []
      step = name && { file, name, run: block?.replace(/^ {4}/gm, '') ?? line }
    } else if (step) {
      const rows = rowsOf(table)
      if (rows.some(r => r.Step !== step.name)) throw new Error(`${file}: a table has another step than "${step.name}"`)
      all.push({ ...step, rows })
      step = undefined
    } else if (all.at(-1)?.file === file) {
      const rows = rowsOf(table)
      if (rows.every(r => r.Step === all.at(-1).name)) all.at(-1).rows.push(...rows)
    }
  }
}
const examples = all.filter(e => e.rows.some(r => 'Request' in r) === (process.env.READS === 'true'))

function run() {
  mkdirSync(`${temp}/examples`)
  for (const [i, e] of examples.entries()) {
    const script = `${temp}/examples/${i}.sh`
    writeFileSync(script, e.run)
    const r = spawnSync('bash', ['-e', script], { encoding: 'utf8', timeout: 60_000, env: { ...process.env, DATA: 'data' } })
    console.log(`--- ${e.name}: ${r.status}\n${r.stdout}${r.stderr}`)
  }
}

function check() {
  const summary = readFileSync(`${temp}/summary.md`, 'utf8')
  console.log(summary)
  const part = title => rowsOf(summary.split(/^### /m).find(p => p.startsWith(`${title}\n`))?.replace(/^.*?\n\n(?=\|)/s, '').split('\n\n')[0] ?? '|\n')
  const expected = /<summary>Alerts that the policy expects.*?\n\n(.*?)\n\n/s.exec(summary)?.[1] ?? '|\n'
  const real = [...part('Alerts'), ...part('Blocked'), ...part('Requests by step'), ...part('Requests that enforce mode would block'), ...rowsOf(expected)].map(row => {
    for (const k in row) {
      row[k] = row[k]
        .replace(/<br><sub>.*?<\/sub>/g, '') // arguments, which the pages leave out
        .replace(/<\/?code>/g, '`')
        .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(n))
        .replace(/ ×\d+$/, '') // several examples can share a row
        .replace('bash › node › ', '') // a real step isn't started by this script
        .replace(/`process \d+`/, '`process 2099`')
    }
    return row
  })
  let failed = 0
  for (const e of examples) {
    for (const want of e.rows) {
      const { Step, Detail, ...rest } = want
      const ok = real.some(row => row.Reason === want.Reason && Object.keys(rest).every(k => row[k] === rest[k]) && (Detail === undefined || row.Detail?.includes(Detail)))
      console.log(`${ok ? 'ok  ' : 'FAIL'} ${Step}`)
      if (ok) continue
      failed++
      console.log(`::error title=${Step}::${e.file} shows a row that the summary doesn't have: ${JSON.stringify(want)}`)
    }
  }
  if (failed > 0) process.exit(1)
}

const parts = { run, check, list: () => console.log(JSON.stringify(examples, null, 1)) }
parts[process.argv[2]]()
