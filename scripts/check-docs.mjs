// Checks the documentation: every link in the built site, and every policy in
// the Markdown files. Also checks that every action is pinned to a commit, in
// the workflows and examples too.
// Usage: node scripts/check-docs.mjs SITE CI_GUARD
import { spawnSync } from 'node:child_process'
import { existsSync, globSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import * as path from 'node:path'

const [site, guard] = process.argv.slice(2)
if (!site || !guard) throw new Error('usage: node scripts/check-docs.mjs SITE CI_GUARD')
const problems = []

const base = /^baseurl: *(\S+)/m.exec(readFileSync('docs/_config.yml', 'utf8'))[1]
const pages = new Map(
  globSync('**/*.html', { cwd: site }).map(file => {
    const html = readFileSync(path.join(site, file), 'utf8')
    return [file, { html, ids: new Set([...html.matchAll(/\sid="([^"]+)"/g)].map(m => m[1])) }]
  }),
)
if (pages.size === 0) problems.push(`${site} has no pages`)
for (const file of globSync('assets/**/*.{css,js,json}', { cwd: site })) {
  if (readFileSync(path.join(site, file), 'utf8').startsWith('<')) problems.push(`${file} is a web page`)
}
let links = 0
for (const [file, { html }] of pages) {
  if (!html.includes('id="site-nav"')) problems.push(`${file} was built without the theme`)
  const from = new URL(`http://site${base}/${file.replace(/index\.html$/, '')}`)
  // Links in code blocks are escaped, so these are all real ones.
  for (const [, link] of html.matchAll(/\s(?:href|src)="([^"]*)"/g)) {
    const to = new URL(link.replaceAll('&amp;', '&'), from)
    // A link to a file of this repository, such as an example.
    const [, own] = /^\/georgejenkins\/ci-guard\/(?:blob|tree)\/HEAD\/(.+)$/.exec(to.pathname) ?? []
    if (own && !existsSync(own)) problems.push(`${file}: the repository has no ${own}`)
    if (to.host !== 'site') continue
    links++
    let target = decodeURIComponent(to.pathname)
    if (!target.startsWith(`${base}/`)) {
      problems.push(`${file}: ${link} leads out of the site`)
      continue
    }
    target = target.slice(base.length + 1)
    if (target === '' || target.endsWith('/')) target += 'index.html'
    const found = path.join(site, target)
    if (!existsSync(found) || !statSync(found).isFile()) problems.push(`${file}: ${link} doesn't exist`)
    else if (to.hash && !pages.get(target)?.ids.has(decodeURIComponent(to.hash.slice(1)))) problems.push(`${file}: ${link} has no such heading`)
  }
}

const fields = ['version', 'match', 'mode', 'dns', 'https', 'tetragon', 'programs', 'credentials', 'risky_settings', 'expected_alerts', 'tls_visibility', 'privileges', 'build_proxy', 'kill_on', 'jobs', 'blocklist', 'enforce_unlisted_from']
const temp = mkdtempSync(path.join(tmpdir(), 'docs-'))
const validate = (kind, file) => spawnSync(guard, ['validate', ...kind, file], { encoding: 'utf8' })
let policies = 0
for (const file of globSync('docs/**/*.md')) {
  const markdown = readFileSync(file, 'utf8')
  if (/\{\{|\{%/.test(markdown.replace(/^\{% raw %\}$.*?^\{% endraw %\}$/gms, ''))) problems.push(`${file}: Jekyll replaces {{ and {%`)
  for (const [, indent, language, block] of markdown.matchAll(/^( *)```(\w+)\n(.*?)^ *```$/gms)) {
    let text = block.replaceAll(new RegExp(`^${indent}`, 'gm'), '')
    if (language === 'json') for (const part of text.startsWith('{\n') ? [text] : text.trim().split('\n')) JSON.parse(part)
    if (language !== 'yaml') continue
    const keys = [...text.matchAll(/^(\w+):/gm)].map(m => m[1])
    if (keys.length === 0 || keys.some(k => !fields.includes(k))) continue
    // A workflow has jobs too, but their names have no file.
    if (keys.includes('jobs') && !/^ {2}\S+\.ya?ml\//m.test(text)) continue
    policies++
    if (!keys.includes('version')) text = `version: 1\n${text}`
    const settings = keys.includes('blocklist') || keys.includes('enforce_unlisted_from')
    const copy = path.join(temp, settings ? 'settings.yml' : 'policy.yml')
    writeFileSync(copy, text)
    const kinds = settings || keys.includes('match') ? [['--central']] : [[], ['--maximum']]
    const results = kinds.map(kind => validate(kind, copy))
    if (!results.some(r => r.status === 0)) problems.push(`${file}: this policy isn't valid:\n${text}${results[0].stdout}${results[0].stderr}`)
  }
}

rmSync(temp, { recursive: true })

let actions = 0
for (const file of ['README.md', ...globSync('{.github,docs,examples}/**/*.{md,yml}')]) {
  for (const [, name, ref] of readFileSync(file, 'utf8').matchAll(/^[ -]*uses: *["']?([\w-][^\s@]*)@(<commit SHA>|[^\s"']+)/gm)) {
    actions++
    if (!/^(?:[0-9a-f]{40}|<commit SHA>)$/.test(ref)) problems.push(`${file}: pin ${name}@${ref} to the ID of a commit`)
  }
}

if (problems.length > 0) {
  console.error(problems.join('\n'))
  process.exit(1)
}
console.log(`Checked ${links} links on ${pages.size} pages, ${policies} policies and ${actions} uses of actions.`)
