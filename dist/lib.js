"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.agentSocket = void 0;
exports.escapeData = escapeData;
exports.warning = warning;
exports.fail = fail;
exports.info = info;
exports.errorMessage = errorMessage;
exports.describePolicy = describePolicy;
exports.readRelease = readRelease;
exports.expectsPolicy = expectsPolicy;
exports.getSetup = getSetup;
exports.exportVariables = exportVariables;
exports.saveState = saveState;
exports.getState = getState;
exports.read = read;
exports.get = get;
exports.unsupported = unsupported;
exports.inContainer = inContainer;
exports.unpackAgent = unpackAgent;
exports.install = install;
exports.writeSummary = writeSummary;
exports.countBlocked = countBlocked;
exports.alertWarnings = alertWarnings;
const node_child_process_1 = require("node:child_process");
const node_crypto_1 = require("node:crypto");
const fs = __importStar(require("node:fs/promises"));
const http = __importStar(require("node:http"));
const os = __importStar(require("node:os"));
const path = __importStar(require("node:path"));
const node_zlib_1 = require("node:zlib");
const docker_ts_1 = require("./docker.js");
exports.agentSocket = '/run/ci-guard/agent.sock';
/** Escapes text so that it can't end a workflow command or start another. */
function escapeData(s) {
    return s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}
function warning(message) {
    process.stdout.write(`::warning title=ci-guard::${escapeData(message)}\n`);
}
/** Marks this job as failed. */
function fail(message) {
    process.stdout.write(`::error title=ci-guard::${escapeData(message)}\n`);
    process.exitCode = 1;
}
/** Prints text from the job, which must not be read as a workflow command. */
function info(message) {
    process.stdout.write(message.replace(/[\r\n]+/g, ' ').replace(/^\s*(::|##\[)/, ' $1').replace(/::/g, ': :') + '\n');
}
function errorMessage(e) {
    return e instanceof Error ? e.message : String(e);
}
/** Describes the policy for the log. */
function describePolicy(policy) {
    if (!policy)
        return '';
    const entry = policy.entry ? ` with the entry ${policy.entry}` : '';
    return ` Policy: ${policy.name || 'strict default'}${entry}, ${policy.mode} mode.${policy.reason ? ` ${policy.reason}` : ''}`;
}
/** Reads the files that say which policies apply. They ship with this action, so a workflow can't choose them. */
async function readRelease(dist) {
    const read = (name) => fs.readFile(path.join(dist, '..', name), 'utf8');
    const optional = (name) => read(name).catch((e) => {
        if (e.code === 'ENOENT')
            return '';
        throw e;
    });
    const { server, standalone = false, github_firewall = false } = JSON.parse(await read('config.json'));
    if (typeof server !== 'string')
        throw new Error('config.json has no server');
    if (typeof standalone !== 'boolean')
        throw new Error('standalone in config.json must be true or false');
    if (typeof github_firewall !== 'boolean')
        throw new Error('github_firewall in config.json must be true or false');
    if (server && standalone)
        throw new Error('config.json has both a server and standalone: true');
    const maximum = standalone ? await optional('maximum-policy.yml') : '';
    if (standalone && !maximum)
        throw new Error('standalone mode needs maximum-policy.yml beside config.json');
    return { server, standalone, github_firewall, settings: await optional('settings.yml'), maximum };
}
/** Reports whether every job must have a policy. Otherwise only the repository's own applies, if it has one. */
function expectsPolicy(release) {
    return release.server !== '' || release.standalone;
}
/** Collects what the agent needs, with a token that proves to the policy server which job this is. */
async function getSetup(release, env = process.env, wait = 1000) {
    const setup = {
        ...release,
        token: '',
        error: '',
        repository: env['GITHUB_REPOSITORY'] ?? '',
        github_token: env['INPUT_GITHUB-TOKEN'] ?? '',
        commit: env['GITHUB_WORKFLOW_SHA'] ?? '',
        // No step has run yet, and none can change the variables that begin with GITHUB_.
        workflow_ref: env['GITHUB_WORKFLOW_REF'] ?? '',
        job: env['GITHUB_JOB'] ?? '',
        workspace: env['GITHUB_WORKSPACE'] ?? '',
    };
    const url = env['ACTIONS_ID_TOKEN_REQUEST_URL'];
    const secret = env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'];
    if (!release.server || !url || !secret)
        return setup;
    for (let i = 0; i < 4; i++) {
        if (i > 0)
            await new Promise(resolve => setTimeout(resolve, wait * 2 ** (i - 1)));
        try {
            const res = await fetch(`${url}&audience=${encodeURIComponent(release.server)}`, {
                headers: { Authorization: `Bearer ${secret}`, Accept: 'application/json; api-version=2.0' },
                signal: AbortSignal.timeout(15_000),
            });
            if (!res.ok)
                throw new Error(`GitHub returned status ${res.status}`);
            const { value } = (await res.json());
            if (typeof value !== 'string' || value === '')
                throw new Error("GitHub's answer has no token");
            process.stdout.write(`::add-mask::${escapeData(value)}\n`);
            return { ...setup, token: value, error: '' };
        }
        catch (e) {
            setup.error = `GitHub gave no identity token (${errorMessage(e)})`;
        }
    }
    return setup;
}
/** Sets variables and folders with programs for later steps. */
async function exportVariables(env, folders = []) {
    const pathFile = process.env['GITHUB_PATH'];
    if (pathFile)
        await fs.appendFile(pathFile, folders.map(f => f + '\n').join(''));
    const file = process.env['GITHUB_ENV'];
    if (!file)
        return;
    for (const [name, value] of Object.entries(env)) {
        if (/[\r\n=]/.test(name) || /[\r\n]/.test(value))
            throw new Error(`the variable ${name} can't be set`);
        await fs.appendFile(file, `${name}=${value}\n`);
    }
}
/** Keeps a value for this action's later hooks. */
async function saveState(name, value) {
    const file = process.env['GITHUB_STATE'];
    if (file)
        await fs.appendFile(file, `${name}=${value}\n`);
}
function getState(name) {
    return process.env[`STATE_${name}`] ?? '';
}
/** Reads one resource from the agent, wherever this job runs. */
async function read(resource) {
    // In enforce mode, the agent gives its socket to the job's container.
    return (await inContainer()) && !(await exists(exports.agentSocket)) ? (0, docker_ts_1.getFromHost)(resource) : get(resource);
}
/** Reads one resource from the agent's socket. */
function get(resource, socketPath = exports.agentSocket, timeout = 30_000) {
    return new Promise((resolve, reject) => {
        const req = http.get({ socketPath, path: resource, timeout }, res => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('error', reject);
            res.on('end', () => {
                const body = Buffer.concat(chunks).toString('utf8');
                if (res.statusCode === 200)
                    resolve(body);
                else
                    reject(new Error(`the agent returned status ${res.statusCode}`));
            });
        });
        req.on('timeout', () => req.destroy(new Error('the agent did not answer in time')));
        req.on('error', reject);
    });
}
/** Returns why this runner can't be monitored, or undefined if it can. */
async function unsupported(platform, arch, root = '/') {
    if (platform !== 'linux')
        return 'only Linux runners are supported';
    if (arch !== 'x64')
        return `${arch} runners aren't supported yet`;
    if (await inContainer(root)) {
        if (await exists(path.join(root, docker_ts_1.dockerSocket)))
            return undefined;
        return "this container can't reach the VM's Docker socket";
    }
    if (!(await exists(path.join(root, 'run/systemd/system')))) {
        return "runners without systemd, such as ubuntu-slim, aren't supported";
    }
    return undefined;
}
function inContainer(root = '/') {
    return exists(path.join(root, '.dockerenv'));
}
async function exists(file) {
    return fs.access(file).then(() => true, () => false);
}
/** Unpacks the agent that ships with this action, after checking its SHA-256. */
async function unpackAgent(dist, dir) {
    const data = (0, node_zlib_1.gunzipSync)(await fs.readFile(path.join(dist, 'ci-guard-agent-linux-amd64.gz')));
    const want = (await fs.readFile(path.join(dist, 'ci-guard-agent-linux-amd64.sha256'), 'utf8')).trim();
    const got = (0, node_crypto_1.createHash)('sha256').update(data).digest('hex');
    if (got !== want)
        throw new Error(`the agent's SHA-256 is ${got}, not ${want}`);
    const file = path.join(dir, 'ci-guard-agent');
    await fs.writeFile(file, data, { mode: 0o755 });
    return file;
}
/** Installs and starts the agent, with the runner's passwordless sudo or Docker. */
async function install(dist, setup) {
    const dir = await fs.mkdtemp(path.join(process.env['RUNNER_TEMP'] || os.tmpdir(), 'ci-guard-'));
    try {
        const contained = await inContainer();
        const agent = await unpackAgent(dist, dir);
        const workspace = contained && setup.workspace ? await (0, docker_ts_1.onHost)(setup.workspace) : setup.workspace;
        // An argument would be visible to every process.
        const file = path.join(dir, 'setup.json');
        await fs.writeFile(file, JSON.stringify({ ...setup, workspace }), { mode: 0o600 });
        return JSON.parse(await (contained ? (0, docker_ts_1.installOnHost)(agent, file) : installWithSudo(agent, file)));
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
}
function installWithSudo(agent, setup) {
    const args = ['-n', agent, 'install', '--setup', setup];
    return new Promise((resolve, reject) => {
        (0, node_child_process_1.execFile)('sudo', args, { timeout: docker_ts_1.setupLimit }, (err, stdout, stderr) => {
            if (err?.killed)
                reject(new Error(`the setup took more than ${docker_ts_1.setupLimit / 60_000} minutes`));
            else if (err)
                reject(new Error(stderr.trim() || err.message));
            else
                resolve(stdout);
        });
    });
}
/** Adds to this job's summary page. */
async function writeSummary(markdown) {
    const file = process.env['GITHUB_STEP_SUMMARY'];
    if (file)
        await fs.appendFile(file, markdown + '\n');
}
/** Counts what the policy or the blocklist stopped. */
function countBlocked(report) {
    return [...report.connections, ...report.lookups, ...report.requests].filter(x => x.blocked).length;
}
/** Describes the alerts worth a warning on the run page, one per kind and step. */
function alertWarnings(report) {
    const lines = new Set();
    for (const a of report.alerts) {
        if (!a.high)
            continue;
        const steps = a.steps.map(i => report.steps[i]?.name ?? 'unknown').join(' or ');
        // ci-guard can't tell who stopped it.
        const cause = a.program ? ` by ${path.basename(a.program)}` : a.detail ? `, because ${a.detail}` : '';
        lines.add(`${a.name}${cause}${steps ? ` in step ${steps}` : ''}`);
    }
    // GitHub shows at most ten warnings from a step.
    return [...lines].slice(0, 9);
}
