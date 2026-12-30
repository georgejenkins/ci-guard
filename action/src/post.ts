import { alertWarnings, errorMessage, getState, info, read, warning, writeSummary, type Report } from './lib.ts'

async function post(): Promise<void> {
  if (getState('started') !== 'true') {
    await writeSummary('## ci-guard: network activity\n\nThis job was not monitored. The log of the setup hook says why.')
    return
  }
  try {
    const report = JSON.parse(await read('/report')) as Report
    await writeSummary(await read('/summary'))
    info(`Connections: ${report.connections.length}. Names looked up: ${report.lookups.length}. Alerts: ${report.alerts.length}. See the job summary.`)
    for (const line of alertWarnings(report)) warning(line)
    if (report.gaps.length > 0) warning(`The report is incomplete: ${report.gaps.join(' ')}`)
  } catch (e) {
    const reason = errorMessage(e)
    warning(`The monitoring agent stopped before the end of the job, so there is no report: ${reason}`)
    await writeSummary(
      '## ci-guard: network activity\n\n> [!WARNING]\n> The monitoring agent stopped before the end of the job, so there is no report. A step may have stopped it.',
    )
  }
}

void post()
