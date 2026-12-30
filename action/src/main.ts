import { errorMessage, fail, getState, info, read, warning, type Health } from './lib.ts'

async function main(): Promise<void> {
  if (getState('started') !== 'true') {
    info('This job is not monitored. The message from the setup hook says why.')
    return
  }
  const problem = getState('enforced') === 'true' ? fail : warning
  try {
    const health = JSON.parse(await read('/health')) as Health
    info(`Monitoring since ${health.started}. The job summary will list connections and alerts.`)
    if (getState('enforced') === 'true') for (const p of health.problems) fail(p)
  } catch (e) {
    problem(`The monitoring agent does not answer: ${errorMessage(e)}`)
  }
}

void main()
