"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const lib_ts_1 = require("./lib.js");
const repository_ts_1 = require("./repository.js");
// If a policy could be in enforce mode, a failure fails the job. Without one it
// is only a warning.
async function pre() {
    let enforced = true;
    let release;
    const failed = (message) => {
        if (enforced)
            (0, lib_ts_1.fail)(message);
        else
            (0, lib_ts_1.warning)(`This job is not monitored: ${message}`);
    };
    // Until the agent answers, only the repository says whether it has a policy.
    const failedEarly = async (message) => {
        if (release && !(0, lib_ts_1.expectsPolicy)(release))
            enforced = await (0, repository_ts_1.couldEnforce)();
        failed(message);
    };
    let health;
    try {
        release = await (0, lib_ts_1.readRelease)(__dirname);
        const reason = await (0, lib_ts_1.unsupported)(process.platform, process.arch);
        if (reason) {
            await failedEarly(`${reason}.`);
            return;
        }
        health = await (0, lib_ts_1.install)(__dirname, await (0, lib_ts_1.getSetup)(release));
        enforced = health.enforced;
    }
    catch (e) {
        await failedEarly((0, lib_ts_1.errorMessage)(e));
        return;
    }
    await (0, lib_ts_1.saveState)('enforced', String(enforced));
    // After a failure, steps that always run need these too.
    try {
        await (0, lib_ts_1.exportVariables)(health.env ?? {}, health.path);
    }
    catch (e) {
        failed((0, lib_ts_1.errorMessage)(e));
        return;
    }
    if (health.state !== 'ready') {
        failed(health.error ?? 'the agent did not start');
        return;
    }
    await (0, lib_ts_1.saveState)('started', 'true');
    const effect = enforced ? 'Everything that the policy does not allow is blocked.' : 'Nothing is blocked, except hosts on the central blocklist.';
    (0, lib_ts_1.info)(`Monitoring since ${health.started} with Tetragon ${health.tetragon}. ${effect}${(0, lib_ts_1.describePolicy)(health.policy)}`);
    for (const p of health.problems)
        (enforced ? lib_ts_1.fail : lib_ts_1.warning)(p);
}
void pre();
