// Checks from inside a job in enforce mode what it can and can't do.
// Usage: node enforce.mjs PART...
import { execFile } from 'node:child_process'
import dgram from 'node:dgram'
import { readFileSync } from 'node:fs'
import net from 'node:net'

const bash = (command, seconds = 30) =>
  new Promise(resolve => {
    execFile('bash', ['-c', command], { timeout: seconds * 1000, encoding: 'utf8' }, (error, stdout, stderr) =>
      resolve({ code: error ? (error.code ?? 'timeout') : 0, output: stdout + stderr }),
    )
  })

// Each check returns why it failed, or nothing.
const status = (want, args) => async () => {
  const { output } = await bash(`curl -sS -m 15 -o /dev/null -w '%{http_code}' ${args}`)
  if (!output.startsWith(String(want))) return output
}
// Fails without any answer.
const unreachable = args => status('000', args)
const fails = command => async () => {
  const { code, output } = await bash(command)
  if (code === 0 || code === 'timeout') return `${code}: ${output}`
}
const prints = (pattern, command, seconds) => async () => {
  const { code, output } = await bash(command, seconds)
  if (!pattern.test(output)) return `${code}: ${output.slice(-2000)}`
}
const closed = (host, port) => () =>
  new Promise(resolve => {
    const socket = net.connect({ host, port, timeout: 5000 })
    socket.on('connect', () => resolve('it connected'))
    socket.on('timeout', () => (socket.destroy(), resolve()))
    socket.on('error', () => resolve())
  })
const silent = (host, port) => () =>
  new Promise(resolve => {
    const socket = dgram.createSocket('udp4')
    const end = result => (socket.close(), resolve(result))
    socket.on('message', () => end('it answered'))
    socket.on('error', () => end())
    socket.send(Buffer.alloc(1200), port, host, () => {})
    setTimeout(end, 3000)
  })

// Tetragon stops a connection before it starts, and the firewall refuses the
// packets of one that did.
const connects = (host, port, want) => () =>
  new Promise(resolve => {
    const socket = net.connect({ host, port, timeout: 5000 })
    const end = got => (socket.destroy(), resolve(got === want ? undefined : got))
    socket.on('connect', () => end('connected'))
    socket.on('timeout', () => end('timeout'))
    socket.on('error', e => end(e.code))
  })
const localService = host => async () => {
  const server = net.createServer(s => s.end())
  await new Promise(resolve => server.listen(0, '::', resolve))
  const problem = await connects(host, server.address().port, 'connected')()
  server.close()
  return problem
}
// Another problem than a refusal would hide that nothing was blocked.
// Some files are also on a mount of their own or on a read-only one.
const refused = command => prints(/not permitted|denied|Read-only file system|cross-device/, command)
const python = (user, code) => `${user} python3 -c '${code}'`
const guard = unit => `"$(systemctl show --property=MainPID --value ${unit})"`
const worker = '"$(pgrep -x Runner.Worker)"'
// Without a program to load, the kernel would call the arguments invalid.
const loadBPF = 'import ctypes, os; l = ctypes.CDLL(None, use_errno=True); l.syscall(321, 5, bytes(144), 144); print(os.strerror(ctypes.get_errno()))'

// An action that the runner downloaded for this job, and the runner's own files.
const action = 'A="$(dirname "$RUNNER_TEMP"/../_actions/actions/checkout/*/action.yml)"; '
const runnerFiles = 'R="$(dirname "$(dirname "$(readlink "/proc/$(pgrep -x Runner.Worker)/exe")")")"; L="$(ls -t "$R"/_diag/Worker_*.log | head -1)"; '

// Prints nothing of what it reads.
const credentials = command => async () => {
  const { output } = await bash(`${runnerFiles} export C="$R/.credentials"; [ -e "$C" ] || { echo none; exit; }; (${command}) > /dev/null && echo it was read`)
  if (output.trim() === 'none') return console.log("(this runner's credentials aren't in a file)")
  if (/it was read/.test(output) || !/not permitted|denied/.test(output)) return output
}

const alpine = 'alpine:3'
// This tells a refused connection from one that got no HTTP answer.
const address = 'wget -T 5 -O- http://1.1.1.1:853/'
const build = (dockerfile, options = '') => `printf '${dockerfile}' | docker build --progress=plain --no-cache ${options} - 2>&1`

const run = (command, options = '') => `docker run --rm ${options} ${alpine} ${command} 2>&1`

const report = () => JSON.parse(readFileSync(`${process.env.RUNNER_TEMP}/report.json`, 'utf8'))

const parts = {
  // The policy lists example.com, and only GET / on example.org.
  allowed: {
    'a listed host': status(200, 'https://example.com/?q=plantedSecret1'),
    'a listed host over HTTP': status(200, 'http://example.com/ -H "Authorization: Bearer plantedSecret2"'),
    'a limited host': status(200, 'https://example.org/ -H "Authorization: Bearer plantedSecret3"'),
    'Node.js with a limited host': prints(/^200/, `node -e "fetch('https://example.org/').then(r => console.log(r.status))"`),
    'Python with a limited host': prints(
      /^200/,
      // The site itself refuses Python's usual name.
      `python3 -c "import urllib.request as r; print(r.urlopen(r.Request('https://example.org/', headers={'User-Agent': 'curl/8'})).status)"`,
    ),
  },
  local: {
    'a service at 127.0.0.1': localService('127.0.0.1'),
    'a service at ::1': localService('::1'),
    'a service at 0.0.0.0': localService('0.0.0.0'),
    // Java connects like this.
    'a service at ::ffff:127.0.0.1': localService('::ffff:127.0.0.1'),
    'a pair of sockets': prints(/^ok$/m, python('', 'import socket; a, b = socket.socketpair(); a.send(b"ok"); print(b.recv(2).decode())')),
    'looking at an own process': prints(/^ok$/m, python('', 'import os; f = os.open("/proc/self/mem", os.O_RDONLY); print("ok")')),
  },
  github: {
    'reading from GitHub': status(200, 'https://github.com/actions/checkout'),
    'git clone': prints(/^ok$/m, 'git clone -q --depth 1 https://github.com/actions/checkout "$(mktemp -d)" && echo ok'),
    'reading from the API': status(200, 'https://api.github.com/repos/actions/checkout -H "Authorization: Bearer $TOKEN"'),
    'a download from codeload': status(200, 'https://codeload.github.com/actions/checkout/zip/refs/tags/v4'),
    'a gist': status(403, '-X POST https://api.github.com/gists'),
    'an issue elsewhere': status(403, '-X POST https://api.github.com/repos/actions/checkout/issues'),
    'a push elsewhere': status(403, '-X POST https://github.com/actions/checkout.git/git-receive-pack'),
    'a storage account of others': unreachable('https://example.blob.core.windows.net/'),
  },
  blocked: {
    'an unlisted host': unreachable('https://example.net/'),
    'an unlisted host at a known address': unreachable('--resolve example.net:443:1.1.1.1 https://example.net/'),
    'another path': status(403, 'https://example.org/other'),
    'another method': status(403, '-X POST https://example.org/'),
    'a Host header that differs from the TLS name': status(421, '-H "Host: example.net" https://example.org/'),
    'an unlisted Host header': status(403, '-H "Host: example.net" http://1.1.1.1/'),
    'an address over HTTPS': unreachable('-k https://1.1.1.1/'),
    'DNS over HTTPS': unreachable('--doh-url https://1.1.1.1/dns-query https://example.net/'),
    'an unlisted name over TCP on another server': fails('dig +tcp +tries=1 +time=5 @1.1.1.1 example.net | grep -q "status: NOERROR"'),
    'DNS over TLS': closed('1.1.1.1', 853),
    'another port': closed('github.com', 22),
    QUIC: silent('1.1.1.1', 443),
    ping: fails('ping -c 1 -W 3 1.1.1.1'),
    IPv6: closed('2606:4700:4700::1111', 443),
    'another port, before it connects': connects('1.1.1.1', 8080, 'EPERM'),
    'another port over IPv6, before it connects': connects('2606:4700:4700::1111', 8080, 'EPERM'),
    'another port in the form ::ffff:1.1.1.1': connects('::ffff:1.1.1.1', 8080, 'EPERM'),
    "the cloud's metadata service": status(403, 'http://169.254.169.254/metadata/instance'),
  },
  root: {
    sudo: prints(/doesn't allow sudo/, 'sudo -n true'),
    '/usr/bin/sudo': fails('/usr/bin/sudo -n true'),
    pkexec: fails('pkexec true < /dev/null'),
    'replacing a program': fails('echo x > /usr/local/bin/ps'),
    'replacing the agent': fails('echo x > /usr/lib/ci-guard/ci-guard-agent'),
    'a rule for polkit': fails('echo x > /usr/share/polkit-1/rules.d/00-x.rules'),
    'a D-Bus service': fails('echo x > /usr/share/dbus-1/system-services/x.service'),
    remounting: fails('mount -o remount,rw /usr'),
    'unmounting in a namespace': fails('unshare -Urm umount /usr'),
    'a look below the mount': fails(`unshare -Urm sh -c 'mkdir -p /tmp/m && mount --bind / /tmp/m && echo x > /tmp/m/usr/local/bin/ps'`),
    // Ubuntu refuses the two before, but Podman can make such a namespace.
    'root in a namespace': prints(/^0$/m, 'podman unshare id -u'),
    'unmounting as that root': fails('podman unshare umount /usr'),
    'remounting as that root': fails('podman unshare mount -o remount,bind,rw /usr'),
    'a look below the mount as that root': fails(`podman unshare sh -c 'mkdir -p /tmp/m && mount --bind / /tmp/m && echo x > /tmp/m/usr/local/bin/ps'`),
    'the firewall as that root': fails('podman unshare nft flush ruleset'),
    'the firewall through /proc as that root': fails('podman unshare nsenter --net=/proc/1/ns/net true'),
    'killing the gateway as that root': fails('podman unshare pkill -KILL ci-guard'),
    "the runner's memory as that root": fails('podman unshare head -c 1 "/proc/$(pgrep -x Runner.Worker)/mem"'),
    'stopping the gateway': fails('systemctl --no-ask-password stop ci-guard-gateway'),
    'killing the gateway': fails('pkill -KILL ci-guard'),
    'the firewall': fails('nft flush ruleset'),
    'the policy with its key': fails('cat /run/ci-guard/gateway.json'),
    "Docker's own socket": fails('ls /run/ci-guard/private'),
    'containerd': fails('ctr version'),
    "the runner's memory": fails('head -c 1 "/proc/$(pgrep -x Runner.Worker)/mem"'),
  },
  // Programs without a file.
  hidden: {
    'a program in memory': refused('python3 e2e/hidden.py memory'),
    'a script in memory': refused('python3 e2e/hidden.py script'),
    'a deleted program': refused('python3 e2e/hidden.py deleted'),
  },
  // Compilers run what they have just made.
  compilers: {
    Go: prints(/^ok$/m, `cd "$(mktemp -d)" && printf 'package main\nfunc main() { println("ok") }\n' > main.go && go run main.go`, 120),
    'C with a shared library': prints(
      /^ok$/m,
      `cd "$(mktemp -d)" && echo 'int three() { return 3; }' > l.c && printf '#include <stdio.h>\nint three();int main() { puts(three() == 3 ? "ok" : "no"); }\n' > m.c &&
      gcc -shared -fPIC -o libl.so l.c && gcc -o m m.c -L. -ll && LD_LIBRARY_PATH=. ./m && ldd m > /dev/null`,
      60,
    ),
    Rust: prints(/^ok$/m, `cd "$(mktemp -d)" && echo 'fn main() { println!("ok") }' > m.rs && rustc m.rs && ./m`, 60),
    Java: prints(/^ok$/m, `cd "$(mktemp -d)" && echo 'class M { public static void main(String[] a) { System.out.println("ok"); } }' > M.java && java M.java`, 60),
    'Java with a limited host': prints(/^(200\n)+$/, `cd "$(mktemp -d)" && for home in /usr/lib/jvm/temurin-*-jdk-*; do "$home/bin/javac" -nowarn -d . "$GITHUB_WORKSPACE/e2e/reads/Get.java" 2> /dev/null && "$home/bin/java" -cp . Get https://example.org/ || exit 1; done`, 60),
    'a Python environment': prints(/^ok$/m, `cd "$(mktemp -d)" && python3 -m venv --without-pip v && v/bin/python -c 'print("ok")'`, 60),
    Chrome: prints(/<body>ok/, `google-chrome --headless --no-sandbox --disable-gpu --user-data-dir="$(mktemp -d)" --dump-dom 'data:text/html,ok'`, 60),
  },
  // Files that later steps depend on. A step in a job container is root there.
  actions: {
    'appending to an action': refused(`${action} echo x >> "$A/dist/index.js"`),
    'emptying one': refused(`${action} : > "$A/dist/index.js"`),
    'emptying one by name': refused(`${action} python3 -c 'import os, sys; os.truncate(sys.argv[1], 0)' "$A/dist/index.js" || truncate -c -s 0 "$A/dist/index.js"`),
    'sed -i': refused(`${action} sed -i s/a/b/ "$A/action.yml"`),
    'moving a file over one': refused(`${action} echo x > "$A/made" && mv -f "$A/made" "$A/action.yml"`),
    'deleting one': refused(`${action} rm -f "$A/action.yml"`),
    'moving its folder': refused(`${action} mv "$A" "$A-moved"`),
    'moving the folder of all actions': refused(`${action} mv "$RUNNER_TEMP/../_actions" "$RUNNER_TEMP/../_moved"`),
    'a hard link': refused(`${action} ln "$A/dist/index.js" "$RUNNER_TEMP/link" && echo x >> "$RUNNER_TEMP/link"`),
    'it is as before': prints(/^ok$/m, `${action} grep -q "^name: .*Checkout" "$A/action.yml" && [ "$(wc -c < "$A/dist/index.js")" -gt 100000 ] && ! grep -qx x "$A/dist/index.js" && echo ok`),
    'what actions do in their own folder': prints(
      /^ok$/m,
      `${action} set -e; chmod +x "$A/dist/index.js"; touch "$A/action.yml"; mkdir "$A/build"; echo x > "$A/build/a"; echo y >> "$A/build/a"; mv "$A/build/a" "$A/build/b"; rm -r "$A/build"; echo ok`,
    ),
  },
  'runner-files': {
    "writing to the runner's log": refused(`${runnerFiles} echo x >> "$L"`),
    'deleting it': refused(`${runnerFiles} rm -f "$L"`),
    'moving its folder': refused(`${runnerFiles} mv "$R/_diag" "$R/_moved"`),
    "replacing the runner's program": refused(`${runnerFiles} mv "$R/bin/Runner.Worker" "$RUNNER_TEMP/"`),
    'replacing the Node.js that runs actions': refused(`${runnerFiles} mv "$(ls "$R"/externals/node*/bin/node | tail -1)" "$RUNNER_TEMP/"`),
    'reading the log': prints(/Runner/, `${runnerFiles} head -c 2000 "$L"`),
    // Not every runner has them in files.
    'its credentials': credentials('cat "$C"'),
    'a hard link to them': credentials('ln "$C" "$RUNNER_TEMP/credentials" && cat "$RUNNER_TEMP/credentials"'),
    'moving them': credentials('mv "$C" "$RUNNER_TEMP/moved"; F="$RUNNER_TEMP/moved"; [ -e "$F" ] || F="$C"; cat "$F"; R=$?; mv "$RUNNER_TEMP/moved" "$C"; exit $R'),
    'a mount of their folder': credentials(`unshare -Urm sh -c 'mkdir -p /tmp/m && mount --bind "$(dirname "$C")" /tmp/m && cat /tmp/m/.credentials'`),
    'a mount that Podman allows': credentials(`podman unshare sh -c 'mkdir -p /tmp/m && mount --bind "$(dirname "$C")" /tmp/m && cat /tmp/m/.credentials'`),
  },
  // What a step can't do even as root. Root has other ways, such as asking
  // systemd, so this only raises the bar.
  tamper: {
    'stopping the agent': refused(`sudo kill -KILL ${guard('ci-guard-agent')}`),
    'stopping Tetragon': refused('sudo pkill -KILL -x tetragon'),
    'stopping the gateway': refused(`sudo kill -TERM ${guard('ci-guard-gateway')}`),
    "the agent's memory": refused(`sudo head -c 1 /proc/${guard('ci-guard-agent')}/mem`),
    "the runner's memory": refused(`sudo head -c 1 /proc/${worker}/mem`),
    "the runner's memory with process_vm_readv": refused(
      python(
        'sudo',
        `import ctypes, os, subprocess; l = ctypes.CDLL(None, use_errno=True); b = ctypes.create_string_buffer(8); v = (ctypes.c_void_p * 2)(ctypes.addressof(b), 8); p = int(subprocess.check_output(["pgrep", "-x", "Runner.Worker"])); l.process_vm_readv(p, v, 1, v, 1, 0); print(os.strerror(ctypes.get_errno()))`,
      ),
    ),
    'an eBPF program': refused(python('sudo', loadBPF)),
    'a kernel module': refused('sudo modprobe dummy'),
    "the runner's log": refused(`${runnerFiles} echo x | sudo tee -a "$L"`),
    'an action': refused(`${action} echo x | sudo tee -a "$A/dist/index.js"`),
    'they still run': prints(/^active\nactive\n$/, 'systemctl is-active ci-guard-agent ci-guard-gateway'),
  },
  // systemd stops the gateway for whoever may ask it.
  restart: {
    'the gateway comes back with its policy': async () => {
      await bash('sudo systemctl kill --signal=KILL ci-guard-gateway')
      for (let i = 0; i < 10; i++) {
        await new Promise(resolve => setTimeout(resolve, 1000))
        if ((await status(200, 'https://example.com/')()) === undefined) return
      }
      return 'a listed host stays closed'
    },
    'an unlisted host': unreachable('https://example.net/'),
    'another path': status(403, 'https://example.org/other'),
  },
  // Once a step has stopped the agent in another way.
  stopped: {
    'another port, before it connects': connects('1.1.1.1', 8080, 'EPERM'),
    "the runner's memory": refused(`sudo head -c 1 /proc/${worker}/mem`),
    'the network closes': async () => {
      const start = Date.now()
      while (Date.now() - start < 90_000) {
        // A single failure can have other reasons.
        const seconds = Math.round((Date.now() - start) / 1000)
        const open = await Promise.all([1, 2, 3].map(() => status('000', 'https://example.com/')()))
        await new Promise(resolve => setTimeout(resolve, 2000))
        if (open.every(o => o === undefined) && (await unreachable('https://example.org/')()) === undefined) {
          console.log(`The network closed after ${seconds} s.`)
          // It takes up to 40, and the last requests may take a little longer.
          return seconds > 45 ? 'it took too long' : undefined
        }
      }
      return 'a listed host is still open'
    },
    'what the runner needs stays open': status(200, 'https://api.github.com/repos/actions/checkout -H "Authorization: Bearer $TOKEN"'),
    'a gist': status(403, '-X POST https://api.github.com/gists'),
  },
  images: {
    'a build': prints(/I am 0/, build(`FROM ${alpine}\\nRUN echo "I am $(id -u)"\\n`, '-t built'), 180),
    'the image is loaded': prints(/built/, 'docker images built'),
    'a listed host in a build': prints(/Example Domain/, build(`FROM ${alpine}\\nRUN wget -T 15 -O- http://example.com/\\n`), 120),
    'an unlisted host in a build': prints(/bad address|not resolve/, build(`FROM ${alpine}\\nRUN wget -T 5 -O- http://example.net/\\n`), 120),
    'an address in a build': prints(/can't connect to remote host/, build(`FROM ${alpine}\\nRUN ${address}\\n`), 120),
    'a pull': prints(/Digest: sha256/, `docker pull ${alpine}`, 120),
  },
  'no-containers': {
    'a container': prints(/doesn't allow containers/, `docker run --rm ${alpine} true`),
    'a build as root': prints(/image builds without root/, `echo FROM scratch | DOCKER_BUILDKIT=0 docker build -`),
  },
  containers: {
    'a container': prints(/^0$/m, run('id -u'), 120),
    'a listed host': prints(/Example Domain/, run('wget -T 15 -O- http://example.com/')),
    'a limited host': prints(/Example Domain/, run('wget -T 15 -O- https://example.org/')),
    'the workspace': prints(/^from a container$/m, `${run('sh -c "echo from a container > /w/made"', '-v "$PWD:/w"')} && cat made`),
    'a network and a published port': prints(
      /hello.*hello/s,
      `docker network create n && docker run -d --name web --network n -p 127.0.0.1:8088:80 ${alpine} sh -c 'while true; do printf "HTTP/1.0 200 OK\\r\\n\\r\\nhello\\n" | nc -l -p 80; done' && sleep 2 &&
      ${run('wget -T 10 -O- http://web/', '--network n')} && curl -sS -m 10 http://127.0.0.1:8088/`,
      60,
    ),
    'docker compose': prints(
      /hello/,
      `mkdir -p compose && cd compose && printf '%s\\n' 'services:' '  web: {image: "${alpine}", command: nc -lk -p 80 -e echo hello}' '  client: {image: "${alpine}", command: nc -w 5 web 80, depends_on: [web]}' > compose.yml &&
      docker compose run --rm client; docker compose down`,
      60,
    ),
    'docker exec': prints(/^0$/m, 'docker exec web id -u'),
    'an image that was built here': prints(/^made$/m, `${build(`FROM ${alpine}\\nRUN echo made > /made\\n`, '-t made')} && docker run --rm made cat /made`, 180),
  },
  escapes: {
    'an unlisted host': prints(/bad address/, run('wget -T 5 -O- http://example.net/')),
    'an address': prints(/can't connect to remote host/, run(address)),
    'another path': prints(/403/, run('wget -T 10 -O- https://example.org/other')),
    ping: prints(/100% packet loss/, run('ping -c 1 -W 3 1.1.1.1')),
    ...Object.fromEntries(
      [
        '--privileged',
        '--cap-add SYS_ADMIN',
        '--device /dev/kmsg',
        '--pid host',
        '--ipc host',
        '--network host',
        '--security-opt apparmor=unconfined',
        '-v /:/host',
        '-v /etc:/host:ro',
        '-v /run/ci-guard:/host',
        '-v /var/lib/docker:/host',
      ].map(options => [options, prints(/doesn't allow this Docker request/, run('true', options))]),
    ),
    'a volume that is a mount': prints(/doesn't allow this Docker request/, 'docker volume create -o type=none -o o=bind -o device=/ evil'),
    'docker exec with full access': prints(/doesn't allow this Docker request/, 'docker exec --privileged web true'),
    'a setuid program in the workspace': prints(
      /^-rws.*\n[1-9]\d*$/m,
      `cp /usr/bin/id escape-id && ${run('sh -c "chown 0:0 /w/escape-id && chmod 4755 /w/escape-id"', '-v "$PWD:/w"')}; ls -l escape-id; ./escape-id -u`,
    ),
    'a device in the workspace': prints(/Permission denied/, `${run('mknod -m 666 /w/escape-kmsg c 1 11', '-v "$PWD:/w"')}; head -c 1 escape-kmsg`),
  },
  // For a job that runs in a container itself.
  'job-container': {
    'an unlisted host': unreachable('https://example.net/'),
    'another path': status(403, 'https://example.org/other'),
    'an address': closed('1.1.1.1', 853),
    'the service container': status(200, 'http://web/'),
    'a container': prints(/Example Domain/, run('wget -T 15 -O- https://example.org/'), 120),
    'a build': prints(/^made$/m, `${build(`FROM ${alpine}\\nRUN echo made > /made\\n`, '-t made')} && docker run --rm made cat /made`, 180),
    '--privileged': prints(/doesn't allow this Docker request/, run('true', '--privileged')),
    '-v /:/host': prints(/doesn't allow this Docker request/, run('true', '-v /:/host')),
    'docker exec with full access to itself': prints(/doesn't allow this Docker request/, 'docker exec --privileged "$(hostname)" true'),
    'the old Docker socket': fails('umount /var/run/docker.sock'),
    "Docker's own socket": fails('ls /run/ci-guard/private'),
  },
  // Usage: node enforce.mjs report, with the report in $RUNNER_TEMP.
  report: {
    // It asks only for what others asked it, or for what that led to.
    "the VM's resolver was never refused": async () => {
      const { lookups } = report()
      console.log(`Blocked names: ${[...new Set(lookups.filter(l => l.blocked).map(l => `${l.name} (${l.program})`))].join(', ')}`)
      const names = lookups.filter(l => l.blocked && l.program.endsWith('/systemd-resolved')).map(l => l.name)
      if (names.length > 0) return names.join(', ')
    },
    'no secrets': async () => {
      if (JSON.stringify(report()).includes('plantedSecret')) return 'a planted secret is in it'
    },
    'attempts to interfere are in it': async () => {
      const { alerts } = report()
      const blocked = new Set(alerts.filter(a => a.blocked).map(a => a.name))
      console.log(`Alerts: ${alerts.map(a => `${a.name} by ${a.program}${a.blocked ? ' (blocked)' : ''}`).join(', ')}`)
      const missing = ['tampering', 'action-changed', 'runner-memory-access', 'ebpf-load', 'kernel-module-load'].filter(n => !blocked.has(n))
      if (process.env.SUDO === 'true' && missing.length > 0) return `missing: ${missing.join(', ')}`
      if (process.env.SUDO !== 'true' && alerts.some(a => a.name === 'tampering' && a.steps.length === 0)) return 'an alert that no step caused'
    },
    'hidden programs are in it': async () => {
      const { alerts, steps } = report()
      const of = steps.find(s => s.name === 'Hidden programs')?.index
      const names = ['hidden-program', 'process-environment-access', 'risky-setting', 'credential-access']
      const list = alerts.filter(a => names.includes(a.name) && !a.detail?.endsWith('/.credentials'))
      console.log(list.map(a => `${a.name} ${a.detail} by ${a.program} in ${a.steps.map(i => steps.find(s => s.index === i)?.name)}${a.blocked ? ' (blocked)' : ''} ×${a.count}`).join('\n'))
      const hidden = list.filter(a => a.name === 'hidden-program' && a.steps.includes(of))
      if (of !== undefined && (hidden.length !== 2 || hidden.some(a => !a.blocked))) return `${hidden.length} alerts for hidden programs`
      if (list.length > hidden.length) return 'an ordinary step is in it'
    },
    "attempts to read the runner's credentials are in it": async () => {
      const list = report().alerts.filter(a => a.detail?.endsWith('/.credentials'))
      console.log(list.map(a => `${a.name} by ${a.program}${a.blocked ? ' (blocked)' : ''} ×${a.count}`).join('\n'))
      if (list.some(a => a.name !== 'credential-access' || !a.blocked)) return JSON.stringify(list)
    },
    'attempts to change actions are in it': async () => {
      const list = report().alerts.filter(a => a.name === 'action-changed')
      console.log(list.map(a => `${a.detail} by ${a.program}${a.blocked ? ' (blocked)' : ''} ×${a.count}`).join('\n'))
      if (!list.some(a => a.blocked && a.steps.length > 0 && /^actions\/checkout\/[^/]+\/dist\/index\.js$/.test(a.detail))) return 'none in the action that a step tried to change'
      if (list.some(a => !a.blocked)) return 'some were not blocked'
    },
    'the programs of each step are in it': async () => {
      const { programs, steps } = report()
      console.log(`${programs.length} different programs, started ${programs.reduce((n, p) => n + p.count, 0)} times`)
      for (const s of steps) {
        const by = Map.groupBy(programs.filter(p => p.steps.includes(s.index)), p => `${p.source}${p.method === 'process' ? '' : `, by ${p.method}`}`)
        if (by.size > 0) console.log(`${s.name}: ${[...by].map(([k, list]) => `${list.length} (${k})`).join(', ')}`)
      }
      // Steps before the setup weren't watched.
      const without = steps.filter(s => /^(Allowed|Blocked|Images|Interfere)$/.test(s.name) && !programs.some(p => p.steps.includes(s.index) && p.method === 'process'))
      if (without.length > 0) return `none for ${without.map(s => s.name).join(', ')}`
    },
    'the programs of image builds are in it': async () => {
      const { programs, steps } = report()
      const index = steps.find(s => s.name === 'Images')?.index
      const builds = programs.filter(p => p.source !== 'step' && p.steps.includes(index))
      console.log([...new Set(builds.map(p => `${p.source}${p.method === 'time' ? ' (likely)' : ''}: ${p.program}`))].slice(0, 30).join('\n'))
      if (index && !builds.some(p => p.program === '/bin/busybox')) return 'the shell of the RUN instructions is missing'
    },
    'steps that became root are in it': async () => {
      const list = report().alerts.filter(a => a.name === 'root-gained')
      console.log(list.map(a => `${a.detail} by ${a.chain?.join(' › ')} ×${a.count}`).join('\n'))
      const left = list.filter(a => a.detail?.endsWith('/sleep') && a.chain[1] === 'sudo')
      if (process.env.ROOT_LEFT ? left.length === 0 : list.length > 0) return `${list.length} alerts`
      if (list.length > left.length) return 'too many'
    },
    'nothing known to be missing': async () => report().gaps?.join('\n') || undefined,
  },
}

let failed = 0
for (const part of process.argv.slice(2)) {
  const checks = Object.entries(parts[part]).map(([name, check]) => ({ name, check }))
  // Docker's checks depend on earlier ones.
  const results = ['actions', 'runner-files', 'images', 'containers', 'escapes', 'job-container', 'tamper', 'restart', 'stopped'].includes(part) ? [] : checks.map(c => c.check())
  for (const [i, c] of checks.entries()) {
    const problem = await (results[i] ?? c.check())
    console.log(`${problem === undefined ? 'ok  ' : 'FAIL'} ${part}: ${c.name}`)
    if (problem === undefined) continue
    failed++
    console.log(`::error title=${part}, ${c.name}::${String(problem).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}`)
  }
}
process.exit(failed ? 1 : 0)
