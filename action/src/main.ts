import { errorMessage, getState, info, read, warning, type Health } from './lib.ts'

async function main(): Promise<void> {
  if (getState('started') !== 'true') {
    info('This job is not monitored. The warning from the setup hook says why.')
    return
  }
  try {
    const health = JSON.parse(await read('/health')) as Health
    info(`Monitoring since ${health.started}. The job summary will list connections and alerts.`)
  } catch (e) {
    warning(`The monitoring agent does not answer: ${errorMessage(e)}`)
  }
}

void main()
