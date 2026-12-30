"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const lib_ts_1 = require("./lib.js");
// This version only monitors, so a failure is a warning and never fails the job.
async function pre() {
    const reason = await (0, lib_ts_1.unsupported)(process.platform, process.arch);
    if (reason) {
        (0, lib_ts_1.warning)(`This job is not monitored: ${reason}.`);
        return;
    }
    try {
        const server = await (0, lib_ts_1.readServer)(__dirname);
        const health = await (0, lib_ts_1.install)(__dirname, server ? await (0, lib_ts_1.getIdentity)(server) : undefined);
        await (0, lib_ts_1.saveState)('started', 'true');
        (0, lib_ts_1.info)(`Monitoring since ${health.started} with Tetragon ${health.tetragon}. Nothing is blocked.${(0, lib_ts_1.describePolicy)(health.policy)}`);
        for (const p of health.problems)
            (0, lib_ts_1.warning)(p);
    }
    catch (e) {
        (0, lib_ts_1.warning)(`This job is not monitored: ${(0, lib_ts_1.errorMessage)(e)}`);
    }
}
void pre();
