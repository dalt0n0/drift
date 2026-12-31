import type { Cause } from '../types'

/** Why a tool failed or did not run, and the one thing to do about it. */
export const CAUSES: Record<Cause, { name: string; next: string; setup?: boolean }> = {
  timed_out: { name: 'Ran out of time', next: 'What it found so far was kept. Leave it out, or start a new scan with a smaller target.' },
  not_installed: { name: 'Not installed', next: 'Leave it out, or ask an administrator to install it on the server.' },
  needs_letter: { name: 'Letter missing', next: 'Have the authorization letter confirmed, then run it again.', setup: true },
  speed_limit: { name: 'Cannot keep to the limit', next: 'Leave it out. It would send more requests than this engagement allows.' },
  not_allowed: { name: 'Not allowed', next: 'Check the dates and the scope, then run it again.', setup: true },
  refused: { name: 'Site refused requests', next: 'Run it again slower. What the site refused was not tested.' },
  other: { name: 'Failed', next: 'The output below shows what happened. Run it again, or leave it out.' },
}
