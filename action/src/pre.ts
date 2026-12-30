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
} from './lib.ts'

// Without a policy server or standalone mode nothing is ever enforced, so a
// failure is only a warning. Otherwise a job whose policy isn't known fails.
async function pre(): Promise<void> {
  let enforced = true
  const failed = (message: string): void => {
    if (enforced) fail(message)
    else warning(`This job is not monitored: ${message}`)
  }
  let health: Health
  try {
    const release = await readRelease(__dirname)
    enforced = expectsPolicy(release)
    const reason = await unsupported(process.platform, process.arch)
    if (reason) {
      failed(`${reason}.`)
      return
    }
    health = await install(__dirname, enforced ? await getSetup(release) : undefined)
    enforced = health.enforced
  } catch (e) {
    failed(errorMessage(e))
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
