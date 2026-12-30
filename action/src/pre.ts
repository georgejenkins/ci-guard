import { errorMessage, info, install, saveState, unsupported, warning } from './lib.ts'

// This version only monitors, so a failure is a warning and never fails the job.
async function pre(): Promise<void> {
  const reason = await unsupported(process.platform, process.arch)
  if (reason) {
    warning(`This job is not monitored: ${reason}.`)
    return
  }
  try {
    const health = await install(__dirname)
    await saveState('started', 'true')
    info(`Monitoring since ${health.started} with Tetragon ${health.tetragon}. Nothing is blocked.`)
    for (const p of health.problems) warning(p)
  } catch (e) {
    warning(`This job is not monitored: ${errorMessage(e)}`)
  }
}

void pre()
