// Checks from inside a job what a policy's list of programs and its limits for
// the kernel do. In monitor mode, everything runs and there are only alerts.
// Usage: node programs.mjs PART
import { spawnSync } from 'node:child_process'
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'

const enforced = process.env.MODE === 'enforce'
let failed = 0
function check(name, ok, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}`)
  if (ok) return
  failed++
  console.log(`::error title=${name}::${String(detail).slice(0, 3000).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}`)
}
const bash = command => {
  const r = spawnSync('bash', ['-c', command], { encoding: 'utf8', timeout: 120_000 })
  return { code: r.status ?? 'timeout', output: r.stdout + r.stderr }
}
function runs(name, command) {
  const { code, output } = bash(command)
  check(name, code === 0 && /^ok$/m.test(output), `${code}: ${output}`)
}
// Another problem than a refusal would hide that nothing was blocked.
function stopped(name, command, pattern = /^ok$/m) {
  const { code, output } = bash(command)
  check(name, enforced ? code !== 0 && /not permitted|denied|execvp failed/.test(output) && !pattern.test(output) : pattern.test(output), `${code}: ${output}`)
}
const script = (name, text) => {
  writeFileSync(name, text)
  chmodSync(name, 0o755)
}

const parts = {
  programs() {
    for (const dir of ['/tmp/allowed', '/tmp/other']) mkdirSync(dir)
    runs('a C compiler', `printf '#include <stdio.h>\\nint main() { puts("ok"); }\\n' | gcc -x c -o /tmp/other/evil - && echo ok`)
    copyFileSync('/tmp/other/evil', '/tmp/allowed/good')
    symlinkSync('/tmp/other/evil', '/tmp/allowed/link')
    script('/tmp/other/script', '#!/bin/sh\necho ok\n')
    script('/tmp/allowed/script', '#!/bin/sh\necho ok\n')
    script('/tmp/allowed/python', "#!/usr/bin/env python3\nprint('ok')\n")
    script('/tmp/allowed/python-directly', "#!/usr/bin/python3\nprint('ok')\n")

    runs('a program in an allowed folder', '/tmp/allowed/good')
    runs('a script in one', '/tmp/allowed/script')
    runs('git', 'git --version > /dev/null && git clone -q . /tmp/allowed/clone && echo ok')
    runs('npm', 'npm --version > /dev/null && echo ok')
    runs('the program for the next step', 'gcc -o /tmp/allowed/features e2e/programs/features.c && echo ok')
    // A new comment keeps Go from running a program that is in its cache already.
    runs('Go', 'mkdir /tmp/allowed/go && cd /tmp/allowed/go && export GOTMPDIR=$PWD && printf \'package main\\nfunc main() { println("ok") }\\n// %s\\n\' "$(date +%N)" > main.go && go run main.go')

    stopped('a program outside the list', '/tmp/other/evil')
    stopped('a link to it in an allowed folder', '/tmp/allowed/link')
    stopped('a script outside the list', '/tmp/other/script')
    stopped('a denied interpreter', `python3 -c 'print("ok")'`)
    stopped('one through env', `env python3 -c 'print("ok")'`)
    stopped('one by another name', `"$(readlink -f /usr/bin/python3)" -c 'print("ok")'`)
    stopped('one of a script', '/tmp/allowed/python-directly')
    stopped('one of a script through env', '/tmp/allowed/python')
    stopped("the kernel's loader with a program", '/lib64/ld-linux-x86-64.so.2 /tmp/other/evil')
    stopped('a denied pattern', 'nc -h && echo ok')
    // Tetragon can't read a path that is longer than this.
    const long = `mkdir /tmp/allowed/deep && cd /tmp/allowed/deep && for i in $(seq 25); do d=$(printf 'd%.0s' $(seq 200)); mkdir $d && cd $d || exit; done && cp /tmp/allowed/good ./long && ./long`
    stopped('a program with a very long path', long)
    rmSync('/tmp/other', { recursive: true })
  },

  features() {
    const { output } = bash('/tmp/allowed/features')
    console.log(output)
    const refused = name => new RegExp(`^${name}: Operation not permitted$`, 'm').test(output)
    // Not every kernel has each of these.
    for (const name of ['io_uring', 'vsock', 'crypto', 'rds']) check(name, refused(name) === enforced, output)
    for (const name of ['unix', 'inet', 'inet6', 'netlink', 'mptcp']) check(name, !refused(name), output)
    stopped('a user namespace', 'unshare -U echo ok')
  },

  // Usage: node programs.mjs report, with the report in $RUNNER_TEMP.
  report() {
    const report = JSON.parse(readFileSync(`${process.env.RUNNER_TEMP}/report.json`, 'utf8'))
    const step = name => report.steps.find(s => s.name === name)?.index
    const alerts = name => report.alerts.filter(a => a.name === name)
    console.log(report.alerts.map(a => `${a.name} ${a.detail} by ${a.program} in ${a.steps.map(i => report.steps.find(s => s.index === i)?.name)}${a.blocked ? ' (blocked)' : ''} ×${a.count}`).join('\n'))

    const list = alerts('program-not-allowed')
    const python = /^\/usr\/bin\/python3\.\d+$/
    const loader = '/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'
    const known = [/^\/tmp\/other\/(evil|script)$/, python, /^\/usr\/bin\/nc\.\w+$/, new RegExp(`^${loader}$`)]
    for (const k of known) check(`an alert for ${k.source}`, list.some(a => k.test(a.detail) && a.steps.includes(step('Programs'))), JSON.stringify(list))
    // The runner starts this step's program itself.
    check('the step with a denied shell', list.some(a => python.test(a.detail) && a.steps.includes(step('A denied shell'))), JSON.stringify(list))
    check('no others', list.every(a => known.some(k => k.test(a.detail))), JSON.stringify(list))
    check('all of them say whether it ran', list.every(a => a.blocked === enforced), JSON.stringify(list))
    const hidden = alerts('hidden-program')
    check('the long path', hidden.length === 1 && hidden[0].blocked === enforced && hidden[0].detail.includes('too long'), JSON.stringify(hidden))

    const features = alerts('kernel-feature-not-allowed')
    const details = features.map(a => a.detail).sort()
    check('parts of the kernel', details.length === 5 && ['a user namespace', 'io_uring'].every(d => details.includes(d)) && features.every(a => a.blocked === enforced && a.steps.includes(step('Parts of the kernel'))), JSON.stringify(features))
    const usual = ['program-not-allowed', 'hidden-program', 'kernel-feature-not-allowed']
    check('no other alerts', report.alerts.every(a => usual.includes(a.name)), JSON.stringify(report.alerts.filter(a => !usual.includes(a.name))))
    check('nothing is missing', !report.gaps?.length, JSON.stringify(report.gaps))
  },
}

parts[process.argv[2]]()
process.exit(failed ? 1 : 0)
