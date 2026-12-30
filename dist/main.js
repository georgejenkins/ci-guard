"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const lib_ts_1 = require("./lib.js");
async function main() {
    if ((0, lib_ts_1.getState)('started') !== 'true') {
        (0, lib_ts_1.info)('This job is not monitored. The warning from the setup hook says why.');
        return;
    }
    try {
        const health = JSON.parse(await (0, lib_ts_1.read)('/health'));
        (0, lib_ts_1.info)(`Monitoring since ${health.started}. The job summary will list connections and alerts.`);
    }
    catch (e) {
        (0, lib_ts_1.warning)(`The monitoring agent does not answer: ${(0, lib_ts_1.errorMessage)(e)}`);
    }
}
void main();
