"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const lib_ts_1 = require("./lib.js");
async function main() {
    if ((0, lib_ts_1.getState)('started') !== 'true') {
        (0, lib_ts_1.info)('This job is not monitored. The message from the setup hook says why.');
        return;
    }
    const problem = (0, lib_ts_1.getState)('enforced') === 'true' ? lib_ts_1.fail : lib_ts_1.warning;
    try {
        const health = JSON.parse(await (0, lib_ts_1.read)('/health'));
        (0, lib_ts_1.info)(`Monitoring since ${health.started}. The job summary will list connections and alerts.`);
        if ((0, lib_ts_1.getState)('enforced') === 'true')
            for (const p of health.problems)
                (0, lib_ts_1.fail)(p);
    }
    catch (e) {
        problem(`The monitoring agent does not answer: ${(0, lib_ts_1.errorMessage)(e)}`);
    }
}
void main();
