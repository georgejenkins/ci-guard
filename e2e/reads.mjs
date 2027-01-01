// Checks from inside a job in monitor mode that encrypted requests are read, and
// that programs whose requests can't be read work as they do without ci-guard.
// Usage: node reads.mjs PART
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, globSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'

const temp = process.env.RUNNER_TEMP
const container = process.env.JOB_CONTAINER === 'true'
let failed = 0
function check(name, ok, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}`)
  if (ok) return
  failed++
  console.log(`::error title=${name}::${String(detail).slice(0, 3000).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}`)
}

// With Java 8, a program can't be started from its source.
const java = (home, url, options = '') => `"${home}/bin/javac" -d . "$GITHUB_WORKSPACE/e2e/reads/Get.java" && ${options} "${home}/bin/java" -cp . Get ${url}`
// The variables with their folders change once another Java is downloaded.
const versions = globSync('/usr/lib/jvm/temurin-*-jdk-amd64').map(home => ({ version: /temurin-(\d+)/.exec(home)[1], home }))

// Each has what a program does, and what the report should then say. With
// request, that is a method, a host and the start of a path. With unread, it is
// why the connection stays encrypted. The name is that of the program. With
// program, its path has to have that in it.
const tools = [
  { name: 'curl', run: 'curl -fsS --http1.1 https://example.com/', request: 'GET example.com/' },
  { name: 'curl with HTTP/2', run: 'curl -fsS --http2 https://pypi.org/simple/six/', request: 'GET pypi.org/simple/six/' },
  // docs/examples/network.md shows this one.
  { name: 'curl with data', run: 'curl -s -d "$DATA" "https://example.com/collect?id=1"', request: 'POST example.com/collect' },
  { name: 'wget', run: 'wget -qO- https://www.iana.org/domains/reserved', request: 'GET www.iana.org/domains/reserved' },
  { name: 'git', run: 'git clone -q --depth 1 https://gitlab.com/gitlab-org/gitlab-test.git', request: 'POST gitlab.com/gitlab-org/gitlab-test.git/git-upload-pack' },
  { name: 'python', run: `python3 -c 'import urllib.request as r; r.urlopen("https://pypi.org/pypi/six/json")'`, request: 'GET pypi.org/pypi/six/json' },
  { name: 'pip', run: 'python3 -m venv v && v/bin/pip -q download --no-deps six==1.16.0', request: 'GET files.pythonhosted.org/packages/', slow: true },
  { name: 'node', run: `node -e 'fetch("https://nodejs.org/dist/index.json").then(r => process.exit(r.ok ? 0 : 1))'`, request: 'GET nodejs.org/dist/index.json' },
  { name: 'npm', run: 'npm view is-odd version', request: 'GET registry.npmjs.org/is-odd' },
  { name: 'go', run: 'GOFLAGS=-mod=mod go mod init x && GOFLAGS=-mod=mod GONOSUMDB=* go get golang.org/x/time@v0.5.0', request: 'GET proxy.golang.org/golang.org/x/time/@v/v0.5.0.info' },
  { name: 'cargo', run: 'cargo init -q --name x . && cargo add -q cfg-if && cargo fetch -q', request: 'GET index.crates.io/cf/g-/cfg-if' },
  { name: 'gem', run: 'gem fetch rake -v 13.0.6', request: 'GET rubygems.org/gems/rake-13.0.6.gem' },
  { name: 'composer', run: 'composer show -a psr/log 1.1.4', request: 'GET repo.packagist.org/p2/psr/log.json' },
  { name: 'dotnet', run: 'dotnet new console -o . --no-restore && dotnet add package Newtonsoft.Json --version 13.0.3', request: 'GET api.nuget.org/v3' },
  { name: 'pwsh', run: `pwsh -c 'Invoke-WebRequest https://packages.microsoft.com/keys/microsoft.asc | Out-Null'`, request: 'GET packages.microsoft.com/keys/microsoft.asc' },
  { name: 'aws', run: 'aws s3api list-objects-v2 --bucket noaa-ghcn-pds --max-keys 1 --no-sign-request --region us-east-1', request: 'GET noaa-ghcn-pds.s3.us-east-1.amazonaws.com/' },
  { name: 'gcloud', run: 'CLOUDSDK_AUTH_DISABLE_CREDENTIALS=true gcloud --quiet storage ls gs://gcp-public-data-landsat/index.csv.gz', request: 'GET storage.googleapis.com/' },
  { name: 'az', run: 'az bicep list-versions', request: 'GET' },
  { name: 'gh', run: 'GH_TOKEN=$TOKEN gh api meta --silent', request: 'GET api.github.com/meta' },
  { name: 'helm', run: 'helm show chart oci://ghcr.io/prometheus-community/charts/prometheus-adapter', request: 'GET ghcr.io/v2/prometheus-community/' },
  { name: 'kubectl', run: 'kubectl --server=https://dl.k8s.io --token=none get --raw /release/stable.txt', request: 'GET dl.k8s.io/release/stable.txt' },
  { name: 'rustup', run: 'rustup check || [ $? = 100 ]', request: 'GET static.rust-lang.org/' },
  { name: 'sudo', run: 'sudo curl -fsS https://www.rfc-editor.org/rfc/rfc2119.txt', request: 'GET www.rfc-editor.org/rfc/rfc2119.txt' },
  { name: 'apt', run: 'sudo apt-get -qq update', request: 'GET packages.microsoft.com/' },
  // The system's own versions of Java accept the certificate.
  ...versions.map(({ version, home }) => ({
    name: `Java ${version}`, program: `/temurin-${version}-`, run: java(home, 'https://repo1.maven.org/maven2/junit/junit/maven-metadata.xml'), request: 'GET repo1.maven.org/maven2/junit/junit/maven-metadata.xml',
  })),
  { name: 'Maven', program: '/java', run: 'mvn -q -B dependency:get -Dartifact=junit:junit:4.13.2 -Dmaven.repo.local=$PWD/m2', request: 'GET repo.maven.apache.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar' },
  { name: 'Gradle', program: '/java', run: 'cp "$GITHUB_WORKSPACE/e2e/reads/build.gradle" . && touch settings.gradle && gradle -q -g $PWD/home download', request: 'GET repo.maven.apache.org/maven2/org/hamcrest/hamcrest/2.2/hamcrest-2.2.jar' },
  { name: 'a host under dns', run: 'curl -fsS https://example.net/', host: 'example.net' },
  { name: 'docker pull', run: 'docker pull -q quay.io/prometheus/busybox:latest', host: 'quay.io', unread: 'it comes from another service on the VM, such as Docker' },
  { name: 'docker run', run: 'docker run --rm node:24-alpine node -e \'fetch("https://jsr.io/").then(r => process.exit(r.ok ? 0 : 1))\'', host: 'jsr.io', unread: 'it comes from a container' },
  { name: 'docker build', run: `printf 'FROM node:24-alpine\\nRUN npm view is-even version\\n' > Dockerfile && docker build -q .`, host: 'registry.npmjs.org', unread: 'it comes from a container' },
  // These run after actions/setup-java, which took one of the system's versions or
  // downloaded one that has its own list.
  { name: 'a selected Java', part: 'selected', program: '/Java_Temurin-Hotspot_jdk/21.', run: java('$JAVA_HOME', 'https://repo1.maven.org/maven2/org/hamcrest/hamcrest/maven-metadata.xml'), request: 'GET repo1.maven.org/maven2/org/hamcrest/hamcrest/maven-metadata.xml' },
  { name: 'a downloaded Java', part: 'downloaded', run: java('$JAVA_HOME', 'https://services.gradle.org/versions/current'), host: 'services.gradle.org', unread: 'this Java program has its own list of certificates' },
  {
    name: "a downloaded Java with the system's list", part: 'downloaded', program: '/Java_Corretto_jdk/', request: 'GET plugins.gradle.org/m2/',
    run: java('$JAVA_HOME', 'https://plugins.gradle.org/m2/', 'JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=/etc/ssl/certs/adoptium/cacerts'),
  },
  // A program with its own list of certificates fails once.
  { name: 'own list', run: 'cat /usr/share/ca-certificates/mozilla/*.crt > ca.crt; ! curl -fsS --cacert ca.crt --capath /nowhere https://letsencrypt.org/ && curl -fsS --cacert ca.crt --capath /nowhere https://letsencrypt.org/', host: 'letsencrypt.org', unread: "the program doesn't accept ci-guard's certificate", fails: true },
  { name: 'own list in Node.js', run: 'env -u NODE_EXTRA_CA_CERTS node "$GITHUB_WORKSPACE/e2e/reads/own-list.mjs"', host: 'www.eff.org', unread: "the program doesn't accept ci-guard's certificate", fails: true },
]
const rejecting = tools.filter(t => t.fails).map(t => t.host)
const inContainer = ['curl', 'curl with HTTP/2', 'curl with data', 'wget', 'git', 'python', 'node', 'npm', 'a host under dns']
const used = tools.filter(t => !container || inContainer.includes(t.name))

function bash(command, cwd) {
  return new Promise(resolve => {
    const p = spawn('bash', ['-c', command], { cwd, stdio: ['ignore', 'pipe', 'pipe'], timeout: 150_000 })
    let output = ''
    for (const s of [p.stdout, p.stderr]) s.on('data', d => (output += d))
    p.on('close', code => resolve({ code, output }))
  })
}

// Everything works, one after the other, because some programs look alike.
async function run(part) {
  for (const [i, t] of used.entries()) {
    if ((t.part ?? 'tools') !== part) continue
    const dir = `${temp}/reads/${i}`
    mkdirSync(dir, { recursive: true })
    const start = Date.now()
    const { code, output } = await bash(t.run, dir)
    check(`${t.name} (${((Date.now() - start) / 1000).toFixed(1)} s)`, code === 0, `${code}: ${output.slice(-1500)}`)
  }
}

const parts = {
  tools: () => run('tools'),
  selected: () => run('selected'),
  downloaded: () => run('downloaded'),

  // Secrets in every part of a request that isn't recorded.
  secrets() {
    const secrets = {}
    const plant = {
      header: s => `header = "X-Planted: ${s}"`,
      auth: s => `header = "Authorization: Bearer ${s}"`,
      cookie: s => `cookie = "id=${s}"`,
      body: s => `data = "${s}"`,
      query: s => `url-query = "q=${s}"`,
    }
    for (const [place, line] of Object.entries(plant)) {
      for (const version of ['--http1.1', '--http2']) {
        const secret = randomBytes(24).toString('base64url')
        secrets[`${place} ${version}`] = secret
        // curl reads it from a file, so that only the request has it.
        writeFileSync(`${temp}/curl.txt`, line(secret))
        const r = spawnSync('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', version, '-K', `${temp}/curl.txt`, `https://www.iana.org/planted-${place}`], { encoding: 'utf8' })
        check(`planted in the ${place} (${version})`, /^[2-5]\d\d$/.test(r.stdout), `${r.status} ${r.stdout} ${r.stderr}`)
      }
    }
    writeFileSync(`${temp}/planted.json`, JSON.stringify(secrets))
  },

  // Usage: node reads.mjs report, with the report in $RUNNER_TEMP.
  report() {
    const text = readFileSync(`${temp}/report.json`, 'utf8')
    const report = JSON.parse(text)
    const list = report.requests.map(q => ({ ...q, line: `${q.method ?? ''} ${q.host}${q.path ?? ''}`.trim() }))
    console.log(list.filter(q => q.source !== 'system').map(q => `${q.program}: ${q.line} ${q.unread ?? q.reason ?? ''} x${q.count}`).join('\n'))
    for (const t of used) {
      const found = t.request
        ? list.find(q => q.line.startsWith(t.request) && q.source !== 'system' && q.steps.length > 0 && (!t.program || q.program.includes(t.program)))
        : list.find(q => q.host === t.host && !q.method && (q.unread ?? '') === (t.unread ?? ''))
      check(`the report has ${t.name}`, found, t.request ?? `${t.host} ${t.unread}`)
      if (!t.request && !t.fails) check(`nothing of ${t.name} was read`, t.name === 'docker build' || !list.some(q => q.host === t.host && q.method), t.host)
    }
    check('there are several versions of Java', container || versions.length >= 4, versions.length)
    check('no request failed but the one that should', !list.some(q => q.reason && !rejecting.includes(q.host)), JSON.stringify(list.filter(q => q.reason)))
    check('a program that rejects the certificate is shown', container || rejecting.every(h => list.some(q => q.host === h && /ci-guard's certificate/.test(q.reason))))

    const planted = JSON.parse(readFileSync(`${temp}/planted.json`, 'utf8'))
    for (const place of ['header', 'auth', 'cookie', 'body', 'query']) {
      check(`the request with a secret in its ${place}`, list.some(q => q.host === 'www.iana.org' && q.path === `/planted-${place}`), 'missing')
    }
    const summary = readFileSync(`${temp}/summary.md`, 'utf8')
    const places = { report: text, summary }
    for (const name of ['journal.txt', 'data.txt']) if (existsSync(`${temp}/${name}`)) places[name] = readFileSync(`${temp}/${name}`, 'latin1')
    for (const [name, content] of Object.entries(places)) {
      const leaks = Object.entries(planted).filter(([, s]) => content.includes(s)).map(([place]) => place)
      check(`no secret in the ${name}`, leaks.length === 0, leaks.join(', '))
    }
    check('the summary lists requests', summary.includes('### Requests by step'), summary.slice(0, 2000))
    const would = summary.split('### Requests that enforce mode would block\n')[1]?.split('\n### ')[0] ?? ''
    check('and those that enforce mode would block', would.includes('registry&#46;npmjs&#46;org'), would)
    check('nothing is missing', report.gaps.length === 0, report.gaps.join('\n'))
  },
}
await parts[process.argv[2]]()
process.exit(failed ? 1 : 0)
