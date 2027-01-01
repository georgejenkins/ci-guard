"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.localFile = void 0;
exports.couldEnforce = couldEnforce;
exports.onlyMonitors = onlyMonitors;
/** Where a repository keeps its own policy. */
exports.localFile = '.github/ci-policy.yml';
/**
 * Reports whether the repository's own policy could be in enforce mode for some job. The agent knows it exactly, but it
 * may not run here. If GitHub doesn't say, the answer is yes.
 */
async function couldEnforce(env = process.env, api = 'https://api.github.com') {
    const token = env['INPUT_GITHUB-TOKEN'];
    const get = (resource, accept) => fetch(`${api}/repos/${env['GITHUB_REPOSITORY']}/${resource}`, {
        headers: { Accept: accept, 'User-Agent': 'ci-guard', ...(token && { Authorization: `Bearer ${token}` }) },
        signal: AbortSignal.timeout(15_000),
    });
    try {
        // Without access to the repository, its file would seem to be missing.
        const commit = await get('commits/HEAD', 'application/vnd.github.sha');
        if (!commit.ok)
            return true;
        const file = await get(`contents/${exports.localFile}?ref=${(await commit.text()).trim()}`, 'application/vnd.github.raw+json');
        if (file.status === 404)
            return false;
        return !file.ok || !onlyMonitors(await file.text());
    }
    catch {
        return true;
    }
}
/** Reports whether a policy file surely has monitor mode for every job. Without a mode it would enforce. */
function onlyMonitors(file) {
    const text = file.replace(/(^|\s)#.*$/gm, '');
    return /^mode:\s*monitor\s*$/m.test(text) && !text.includes('enforce');
}
