// Runs the workflows in docs/recipes with their policies, against the small
// projects in e2e/recipes.
// Usage: node recipes.mjs list | policy ID | prepare ID | check ID
import { appendFileSync, cpSync, existsSync, globSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as path from 'node:path'

const { RUNNER_TEMP: temp, GITHUB_WORKSPACE: workspace } = process.env
const here = import.meta.dirname
const slug = text => text.toLowerCase().replace(/[^a-z0-9]+/g, '-')

// A recipe is a policy, and the workflow before it. If each job has a policy, it
// is the one for the job that publishes. The other is a recipe of its own.
const recipes = new Map()
for (const file of globSync('../docs/recipes/*.md', { cwd: here }).sort()) {
  for (const section of readFileSync(path.join(here, file), 'utf8').split(/^## /m).slice(1)) {
    let workflow
    for (const [, yaml] of section.matchAll(/^```yaml\n(.*?)^```$/gms)) {
      if (/^jobs:/m.test(yaml)) workflow = yaml
      else if (/^version:/m.test(yaml)) recipes.set(slug(`${path.basename(file, '.md')} ${section.split('\n')[0]}`), { file, workflow, policy: yaml })
    }
  }
}

// What a test can't do: publish, deploy, or log in to an account. It sends
// requests that are refused instead, so that the policy still has to allow them.
const refused = command => `${command} || true`
const none = 'curl -sS -o /dev/null -w "%{http_code}\\n"'
const instead = {
  'containers-build-and-push-an-image': [[' --push .', ` . && ${refused('docker push "ghcr.io/example-org/api:$GITHUB_SHA"')}`]],
  'github-create-a-release': [
    ['- run: gh release create "$GITHUB_REF_NAME" dist/* --generate-notes', `- run: ${none} -X POST "https://uploads.github.com/repos/example-org/api/releases/1/assets?name=x"
- run: ${refused('gh release create "$GITHUB_REF_NAME" dist/* --generate-notes')}`],
  ],
  'github-scan-with-codeql': [[/\/analyze@.*/, '$&\n  with:\n    upload: never']],
  'publish-npm': [
    ['npm publish ./*.tgz --access public', `env -u ACTIONS_ID_TOKEN_REQUEST_URL npm publish ./*.tgz --access public --dry-run
- run: ${none} https://registry.npmjs.org/-/package/@example-org%2fsample/visibility
- run: ${none} -X PUT https://registry.npmjs.org/@example-org%2fsample
- run: ${none} -X POST https://registry.npmjs.org/-/npm/v1/oidc/token/exchange/package/@example-org%2fsample
- run: ${none} https://fulcio.sigstore.dev/ https://rekor.sigstore.dev/ https://tuf-repo-cdn.sigstore.dev/`],
  ],
  'publish-pypi': [
    ['uv publish --trusted-publishing always', `${refused('uv publish --trusted-publishing never --token invalid')}
- run: ${none} https://upload.pypi.org/_/oidc/audience
- run: ${none} --json '{"token":"invalid"}' https://upload.pypi.org/_/oidc/mint-token`],
  ],
  aws: [
    [/- uses: aws-actions.*?aws-region: \S+\n/s, `- run: |
    echo AWS_ACCESS_KEY_ID=invalid >> "$GITHUB_ENV"
    echo AWS_SECRET_ACCESS_KEY=invalid >> "$GITHUB_ENV"
    echo AWS_REGION=eu-west-1 >> "$GITHUB_ENV"
- run: aws sts get-caller-identity\n`],
    [/^((?:- | {2})run: (?:aws|docker) .*)$/gm, '$1 || true'],
  ],
  'google-cloud-deploy-to-cloud-run': [
    [/- uses: google-github-actions.*?\n(?=- run)/s, `- run: |
    echo CLOUDSDK_AUTH_ACCESS_TOKEN=invalid >> "$GITHUB_ENV"
    echo CLOUDSDK_CORE_PROJECT=example-project >> "$GITHUB_ENV"\n`],
    [/^(- run: (?:docker|gcloud run) .*)$/gm, '$1 || true'],
  ],
  'azure-deploy-to-app-service': [
    [/- uses: azure\/login.*?\n(?=- run)/s, '- run: az login --service-principal --username 00000000-0000-0000-0000-000000000000 --password invalid --tenant 00000000-0000-0000-0000-000000000000 || true\n'],
    [/^(- run: az webapp .*)$/m, '$1 || true'],
  ],
  'kubernetes-deploy-with-helm': [[
    '- run: helm upgrade --install api ./chart --atomic',
    `- run: |
    kubectl config set-cluster main --server=https://0123456789abcdef0123456789abcdef.gr7.eu-west-1.eks.amazonaws.com
    kubectl config set-context main --cluster=main
    kubectl config use-context main
- run: helm template api ./chart
- run: timeout 20 helm upgrade --install api ./chart --atomic || true`,
  ]],
}

// What the job before hands over, in the recipes with two jobs.
const made = {
  'github-create-a-release': 'mkdir dist && cp index.js dist/',
  'publish-npm': 'npm pack',
  'publish-pypi': 'mkdir dist && tar -czf dist/sample-1.0.0.tar.gz sample-1.0.0',
}

// The last job is the one that publishes. GitHub's action for Pages can only do
// that for real, so this one runs the job before it.
const tested = { 'github-deploy-to-pages': 'build' }

// A cache would hide what a tool downloads. Only npm's tests use one, with a new key
// each time.
const uncached = [
  [/^ {4}cache: .*\n/gm, ''],
  [/^( {4})go-version-file: .*\n/gm, '$&$1cache: false\n'],
  [/^( {4})bundler-cache: .*\n/gm, `$&$1cache-version: ${process.env.GITHUB_RUN_ID}-${process.env.MODE}\n`],
  [/^- uses: astral-sh\/setup-uv@.*\n/gm, '$&  with:\n    enable-cache: false\n'],
  [/^- uses: gradle\/actions\/setup-gradle@.*\n/gm, '$&  with:\n    cache-disabled: true\n'],
]

const of = id => recipes.get(id) ?? (() => { throw new Error(`no recipe ${id}`) })()

function policy(id) {
  const { REPOSITORY_ID, WORKFLOW_REF, MODE, GITHUB_JOB } = process.env
  const text = of(id).policy
    .replace(/^match:\n(?: .*\n)+/m, match => `match:\n  repository_id: "${REPOSITORY_ID}"\n  workflow_ref: ${WORKFLOW_REF}\n${/^ {2}job:/m.test(match) ? `  job: [${GITHUB_JOB}]\n` : ''}`)
    .replace(/^mode: .*/m, `mode: ${MODE || 'enforce'}`)
    // CodeQL really stores its database, but only on the default branch.
    .replace('/repos/example-org/api/code-scanning/', `/repos/${process.env.GITHUB_REPOSITORY}/code-scanning/`)
  mkdirSync(`${temp}/policies`, { recursive: true })
  writeFileSync(`${temp}/policies/recipe.yml`, text)
  console.log(text)
}

// Puts the project into the workspace, with the workflow's steps as an action.
// The steps themselves are GitHub's to run, so this can't be a script.
function prepare(id) {
  const { workflow } = of(id)
  // The guard job has no steps of its own. Here each job identifies itself instead.
  const jobs = workflow.split(/^jobs:\n/m)[1].split(/^(?= {2}[\w-]+:\n)/m).filter(j => /^ {4}steps:\n/m.test(j))
  const job = tested[id] ? jobs.find(j => j.startsWith(`  ${tested[id]}:\n`)) : jobs.at(-1)
  const stepsOf = j => j.split(/^ {4}steps:\n/m)[1].replace(/^ {6}/gm, '').split(/^(?=- )/m)
  const items = stepsOf(job)
  let steps
  if (!items[0].startsWith('- uses: example-org/ci-guard@')) throw new Error(`${id} doesn't start with ci-guard`)
  steps = items.slice(1).filter(s => !s.startsWith('- uses: actions/checkout@')).join('')
  const variables = /^env:\n((?: {2}\w+: .*\n)+)/m.exec(workflow)?.[1].trimEnd().split('\n').map(v => v.trim().replace(/ #.*/, '').replace(': ', '='))
  steps = steps.replace(/- uses: actions\/download-artifact@(?:.*\n)(?: .*\n)+/, download => {
    const upload = stepsOf(jobs[0]).find(s => s.startsWith('- uses: actions/upload-artifact@'))
    const named = step => step.replace(/^ {4}name: .*/m, `    name: ${id}-${process.env.MODE}`)
    return `- run: ${made[id]}\n${named(upload)}    retention-days: 1\n- run: rm -rf dist *.tgz && sleep 10 # GitHub may not list it at once\n${named(download)}`
  })
  if (variables) steps = `- run: printf '%s\\n' ${variables.map(v => `'${v}'`).join(' ')} >> "$GITHUB_ENV"\n${steps}`
  for (const [from, to] of [...(/^(aws|kubernetes)-/.test(id) ? instead.aws : []), ...(instead[id] ?? [])]) {
    const changed = steps.replace(from, typeof to === 'string' && typeof from === 'string' ? () => to : to)
    if (changed === steps) throw new Error(`${id} has no ${from}`)
    steps = changed
  }
  if (id !== 'node-npm') for (const [from, to] of uncached) steps = steps.replace(from, to)
  steps = steps.split(/^(?=- )/m).map(s => (/^(- | {2})run:/m.test(s) ? `${s.trimEnd()}\n  shell: bash\n` : s)).join('')
  const project = path.join(here, 'recipes', id)
  if (!existsSync(project)) throw new Error(`there is no project for ${id}`)
  for (const name of readdirSync(workspace)) if (name !== '.git') rmSync(path.join(workspace, name), { recursive: true })
  cpSync(project, workspace, { recursive: true })
  const lock = path.join(workspace, 'package-lock.json')
  if (existsSync(lock)) {
    // Another key for the cache in each run and mode, so that everything is downloaded.
    const run = Number(process.env.GITHUB_RUN_ID) % 10_000
    appendFileSync(lock, ' '.repeat(2 * run + (process.env.MODE === 'enforce' ? 1 : 0)))
  }
  mkdirSync(path.join(workspace, '.recipe'))
  const action = `name: ${id}\ndescription: ${id}\nruns:\n  using: composite\n  steps:\n${steps.replace(/^(?=.)/gm, '    ')}`
  writeFileSync(path.join(workspace, '.recipe/action.yml'), action)
  console.log(action)
}

// What the pages say is blocked without harm.
const harmless = {
  'azure-deploy-to-app-service': /^azcliprod\.blob\.core\.windows\.net/,
  'browser-tests-cypress': /^redirector\.gvt1\.com/,
  'dotnet-build-and-test': /^(?:aka\.ms|ci\.dot\.net|(?:[\w-]+\.)+(?:digicert|symantec|symcb|symcd)\.com)/,
  'google-cloud-deploy-to-cloud-run': /^metadata\.google\.internal/,
  'php-build-and-test': /^packagist\.org/,
}

const covers = (entry, host) => (entry.startsWith('*.') ? host.endsWith(entry.slice(1)) : entry === host)

function check(id) {
  const { policy: text } = of(id)
  const report = JSON.parse(readFileSync(`${temp}/report.json`, 'utf8'))
  const ours = list => list.filter(x => !['runner', 'system'].includes(x.source))
  const name = x => x.name ?? x.host ?? x.hosts?.join(' or ')
  const line = x => `${name(x) || x.address}${x.port ? `:${x.port}` : ''} ${x.method_ ?? ''}${x.path ?? ''} by ${x.program}${x.reason ? `: ${x.reason}` : ''}`
  // If a name has no address, the resolver tries it with the VM's own domain too.
  const lookups = ours(report.lookups).filter(l => !/\.(?:internal\.cloudapp\.net|(?:compute|ec2)\.internal)$/.test(l.name))
  const requests = ours(report.requests)
  const connections = ours(report.connections)
  const print = (title, list) => console.log(`--- ${title}\n${[...new Set(list)].join('\n')}`)
  print('sources', [...report.lookups, ...report.connections].map(x => x.source))
  print('lookups', lookups.map(l => `${l.allowed === false ? 'OUTSIDE ' : ''}${l.blocked ? 'BLOCKED ' : ''}${line(l)}`))
  print('requests', requests.map(r => `${r.blocked ? 'BLOCKED ' : ''}${r.method ?? ''} ${line(r)}`))
  print('connections', connections.map(c => `${c.blocked ? 'BLOCKED ' : ''}${line(c)}`))
  print('alerts', report.alerts.map(a => `${a.name} ${a.detail ?? ''} by ${a.chain?.join(' › ') ?? a.program}${a.blocked ? ' (blocked)' : ''}`))
  const listed = [...text.matchAll(/^dns: \[(.*)\]|^ {2}- (?:host: )?([a-z0-9*.-]+\.[a-z]+)$/gm)].flatMap(m => (m[1] ?? m[2] ?? '').split(/, */)).filter(Boolean)
  const used = new Set([...lookups, ...requests, ...connections].flatMap(x => [name(x), ...(x.hosts ?? [])]).filter(Boolean))
  print('listed but not used', listed.filter(entry => ![...used].some(host => covers(entry, host))))
  const problems = [
    ...lookups.filter(l => l.blocked && l.allowed !== true).map(line),
    ...requests.filter(r => r.blocked).map(line),
    ...connections.filter(c => c.blocked).map(line),
    ...report.alerts.map(a => `the alert ${a.name}, ${a.detail ?? ''}`),
  ].filter(p => !harmless[id]?.test(p))
  for (const p of new Set(problems)) console.log(`::error title=${id}::${p}`)
  if (problems.length > 0) process.exit(1)
}

const [part, id] = process.argv.slice(2)
if (part === 'list') console.log(JSON.stringify([...recipes.keys()]))
else ({ policy, prepare, check })[part](id)
