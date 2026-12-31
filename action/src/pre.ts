import {
  describePolicy,
  errorMessage,
  expectsPolicy,
  exportVariables,
  fail,
  getSetup,
  info,
  install,
  readRelease,
  saveState,
  unsupported,
  warning,
  type Health,
  type Release,
} from './lib.ts'
import { couldEnforce } from './repository.ts'

// If a policy could be in enforce mode, a failure fails the job. Without one it
// is only a warning.
async function pre(): Promise<void> {
  let enforced = true
  let release: Release | undefined
  const failed = (message: string): void => {
    if (enforced) fail(message)
    else warning(`This job is not monitored: ${message}`)
  }
  // Until the agent answers, only the repository says whether it has a policy.
  const failedEarly = async (message: string): Promise<void> => {
    if (release && !expectsPolicy(release)) enforced = await couldEnforce()
    failed(message)
  }
  let health: Health
  try {
    release = await readRelease(__dirname)
    const reason = await unsupported(process.platform, process.arch)
    if (reason) {
      await failedEarly(`${reason}.`)
      return
    }
    health = await install(__dirname, await getSetup(release))
    enforced = health.enforced
  } catch (e) {
    await failedEarly(errorMessage(e))
    return
  }
  await saveState('enforced', String(enforced))
  // After a failure, steps that always run need these too.
  try {
    await exportVariables(health.env ?? {}, health.path)
  } catch (e) {
    failed(errorMessage(e))
    return
  }
  if (health.state !== 'ready') {
    failed(health.error ?? 'the agent did not start')
    return
  }
  await saveState('started', 'true')
  const effect = enforced ? 'Everything that the policy does not allow is blocked.' : 'Nothing is blocked, except hosts on the central blocklist.'
  info(`Monitoring since ${health.started} with Tetragon ${health.tetragon}. ${effect}${describePolicy(health.policy)}`)
  for (const p of health.problems) (enforced ? fail : warning)(p)
}

void pre()
