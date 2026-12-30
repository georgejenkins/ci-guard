"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const lib_ts_1 = require("./lib.js");
async function post() {
    if ((0, lib_ts_1.getState)('started') !== 'true') {
        await (0, lib_ts_1.writeSummary)('## ci-guard: network activity\n\nThis job was not monitored. The log of the setup hook says why.');
        return;
    }
    try {
        const report = JSON.parse(await (0, lib_ts_1.read)('/report'));
        await (0, lib_ts_1.writeSummary)(await (0, lib_ts_1.read)('/summary'));
        (0, lib_ts_1.info)(`Connections: ${report.connections.length}. Names looked up: ${report.lookups.length}. Alerts: ${report.alerts.length}. See the job summary.`);
        for (const line of (0, lib_ts_1.alertWarnings)(report))
            (0, lib_ts_1.warning)(line);
        if (report.gaps.length > 0)
            (0, lib_ts_1.warning)(`The report is incomplete: ${report.gaps.join(' ')}`);
    }
    catch (e) {
        const reason = (0, lib_ts_1.errorMessage)(e);
        (0, lib_ts_1.warning)(`The monitoring agent stopped before the end of the job, so there is no report: ${reason}`);
        await (0, lib_ts_1.writeSummary)('## ci-guard: network activity\n\n> [!WARNING]\n> The monitoring agent stopped before the end of the job, so there is no report. A step may have stopped it.');
    }
}
void post();
