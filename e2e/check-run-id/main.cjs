require('node:fs').appendFileSync(process.env.GITHUB_OUTPUT, `check-run-id=${process.env['INPUT_CHECK-RUN-ID']}\n`)
