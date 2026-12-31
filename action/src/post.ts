import {
  alertWarnings,
  countBlocked,
  errorMessage,
  fail,
  getState,
  info,
  read,
  warning,
  writeSummary,
  type Health,
  type Report,
} from './lib.ts'

async function post(): Promise<void> {
  if (getState('started') !== 'true') {
    await writeSummary('## ci-guard: network activity\n\nThis job was not monitored. The log of the setup hook says why.')
    return
  }
  const enforced = getState('enforced') === 'true'
  // The policy server may know more about what this job did. Without an answer
  // from it, the report says what is missing.
  await read('/flush').catch(() => '')
  try {
    const report = JSON.parse(await read('/report')) as Report
    await writeSummary(await read('/summary'))
    info(
      `Connections: ${report.connections.length}. Names looked up: ${report.lookups.length}. ` +
        `Blocked: ${countBlocked(report)}. Alerts: ${report.alerts.length}. See the job summary.`,
    )
    for (const line of alertWarnings(report)) warning(line)
    if (report.gaps.length > 0) warning(`The report is incomplete: ${report.gaps.join(' ')}`)
    if (enforced) for (const p of (JSON.parse(await read('/health')) as Health).problems) fail(p)
  } catch (e) {
    const message = `The monitoring agent stopped before the end of the job, so there is no report: ${errorMessage(e)}`
    if (enforced) fail(message)
    else warning(message)
    await writeSummary(
      '## ci-guard: network activity\n\n> [!WARNING]\n> The monitoring agent stopped before the end of the job, so there is no report. A step may have stopped it.',
    )
  }
}

void post()
