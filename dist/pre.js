"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const lib_ts_1 = require("./lib.js");
// Without a policy server or standalone mode nothing is ever enforced, so a
// failure is only a warning. Otherwise a job whose policy isn't known fails.
async function pre() {
    let enforced = true;
    const failed = (message) => {
        if (enforced)
            (0, lib_ts_1.fail)(message);
        else
            (0, lib_ts_1.warning)(`This job is not monitored: ${message}`);
    };
    let health;
    try {
        const release = await (0, lib_ts_1.readRelease)(__dirname);
        enforced = (0, lib_ts_1.expectsPolicy)(release);
        const reason = await (0, lib_ts_1.unsupported)(process.platform, process.arch);
        if (reason) {
            failed(`${reason}.`);
            return;
        }
        health = await (0, lib_ts_1.install)(__dirname, enforced ? await (0, lib_ts_1.getSetup)(release) : undefined);
        enforced = health.enforced;
    }
    catch (e) {
        failed((0, lib_ts_1.errorMessage)(e));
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
