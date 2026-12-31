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
exports.setupLimit = exports.dockerSocket = void 0;
exports.containerId = containerId;
exports.hostPath = hostPath;
exports.splitOutput = splitOutput;
exports.onHost = onHost;
exports.installOnHost = installOnHost;
exports.getFromHost = getFromHost;
// A job with container: runs this action inside that container. The agent has
// to run on the VM, so helper containers do what the action can't do itself.
const fs = __importStar(require("node:fs/promises"));
const http = __importStar(require("node:http"));
const os = __importStar(require("node:os"));
const path = __importStar(require("node:path"));
// The runner mounts this into every job container.
exports.dockerSocket = '/var/run/docker.sock';
/** Setup normally takes seconds. The agent gives up after 6 minutes and then says why. */
exports.setupLimit = 7 * 60_000;
function request(method, resource, body, socketPath, timeout) {
    return new Promise((resolve, reject) => {
        const data = body === undefined ? undefined : JSON.stringify(body);
        const headers = data === undefined ? {} : { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) };
        const req = http.request({ socketPath, method, path: resource, headers, timeout }, res => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('error', reject);
            res.on('end', () => {
                const out = Buffer.concat(chunks);
                if ((res.statusCode ?? 500) < 300)
                    resolve(out);
                else
                    reject(new Error(`Docker returned status ${res.statusCode}: ${out.toString('utf8').trim().slice(0, 500)}`));
            });
        });
        req.on('timeout', () => req.destroy(new Error('Docker did not answer in time')));
        req.on('error', reject);
        req.end(data);
    });
}
/** Finds this container's ID in its mounts, or falls back to its host name. */
function containerId(mountinfo, hostname) {
    return /\/containers\/([0-9a-f]{64})\/(?:hostname|hosts|resolv\.conf) /.exec(mountinfo)?.[1] ?? hostname;
}
/** Translates a path in this container to the VM's path for the same file. */
function hostPath(self, file) {
    const mount = self.Mounts.filter(m => file === m.Destination || file.startsWith(m.Destination + '/')).sort((a, b) => b.Destination.length - a.Destination.length)[0];
    if (!mount)
        throw new Error(`${file} is not shared with the VM`);
    return mount.Source + file.slice(mount.Destination.length);
}
/** Splits container output, which Docker sends as frames with a header. */
function splitOutput(data) {
    const out = [];
    const err = [];
    for (let i = 0; i + 8 <= data.length;) {
        const end = i + 8 + data.readUInt32BE(i + 4);
        (data[i] === 2 ? err : out).push(data.subarray(i + 8, end));
        i = end;
    }
    return { stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') };
}
async function findSelf(socket) {
    const id = containerId(await fs.readFile('/proc/self/mountinfo', 'utf8'), os.hostname());
    return JSON.parse((await request('GET', `/containers/${id}/json`, undefined, socket, 30_000)).toString('utf8'));
}
async function run(self, entrypoint, hostConfig, socket, timeout) {
    const created = await request('POST', '/containers/create', {
        // This job's own image is always there, so nothing is downloaded.
        Image: self.Image,
        Entrypoint: entrypoint,
        Cmd: [],
        User: '0',
        WorkingDir: '/',
        Healthcheck: { Test: ['NONE'] },
        HostConfig: { LogConfig: { Type: 'json-file' }, ...hostConfig },
    }, socket, 30_000);
    const { Id: id } = JSON.parse(created.toString('utf8'));
    try {
        await request('POST', `/containers/${id}/start`, undefined, socket, 30_000);
        const wait = await request('POST', `/containers/${id}/wait`, undefined, socket, timeout);
        const { StatusCode: status } = JSON.parse(wait.toString('utf8'));
        const { stdout, stderr } = splitOutput(await request('GET', `/containers/${id}/logs?stdout=1&stderr=1`, undefined, socket, 30_000));
        if (status !== 0)
            throw new Error(stderr.trim() || `the helper container exited with ${status}`);
        return stdout;
    }
    finally {
        await request('DELETE', `/containers/${id}?force=1&v=1`, undefined, socket, 30_000).catch(() => undefined);
    }
}
/** Returns the VM's path for a file in this container. */
async function onHost(file, socket = exports.dockerSocket) {
    return hostPath(await findSelf(socket), file);
}
/** Installs the agent on the VM. This needs full access to the VM, like sudo does. */
async function installOnHost(agent, setup, socket = exports.dockerSocket) {
    const self = await findSelf(socket);
    const mounted = (file) => path.posix.join('/host', hostPath(self, file));
    const command = [mounted(agent), 'install', '--root', '/host', ...(setup ? ['--setup', mounted(setup)] : [])];
    const hostConfig = {
        Privileged: true,
        PidMode: 'host',
        NetworkMode: 'host',
        Mounts: [{ Type: 'bind', Source: '/', Target: '/host' }],
    };
    return run(self, command, hostConfig, socket, exports.setupLimit);
}
/** Reads one resource from the agent on the VM, with no special access. */
async function getFromHost(resource, socket = exports.dockerSocket) {
    const hostConfig = {
        NetworkMode: 'none',
        CapDrop: ['ALL'],
        Mounts: [
            { Type: 'bind', Source: '/run/ci-guard', Target: '/run/ci-guard', ReadOnly: true },
            { Type: 'bind', Source: '/usr/lib/ci-guard/ci-guard-agent', Target: '/ci-guard-agent', ReadOnly: true },
        ],
    };
    return run(await findSelf(socket), ['/ci-guard-agent', 'get', resource], hostConfig, socket, 60_000);
}
