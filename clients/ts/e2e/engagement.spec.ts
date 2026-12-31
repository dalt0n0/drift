import { expect, test, type Browser, type Page } from '@playwright/test'

// The users of backend/tests/ui_server.py
const PASSWORD = 'Ui-Test-Password-1' // pragma: allowlist secret
const TITLE = 'External test'

// What the pages tried to load or run against their Content-Security-Policy
const blocked: string[] = []
test.afterEach(() => expect(blocked).toEqual([]))

async function signIn(browser: Browser, username: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage()
  // Anything the page logs as an error is a bug
  page.on('pageerror', error => { throw error })
  page.on('console', message => { if (/Content Security Policy/.test(message.text())) blocked.push(message.text()) })
  await page.goto('/')
  await page.getByLabel('Username').fill(username)
  await page.getByLabel('Password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
  return page
}

test('from a new engagement to the report the client downloads', async ({ browser }) => {
  const tester = await signIn(browser, 'tess')

  await test.step('set up', async () => {
    await tester.getByRole('button', { name: 'New engagement' }).click()
    await tester.getByLabel('Title', { exact: true }).fill(TITLE)
    await tester.getByLabel('Client', { exact: true }).fill('Acme')
    await tester.getByRole('button', { name: 'Create' }).click()
    await expect(tester.getByRole('heading', { name: TITLE })).toBeVisible()

    await tester.getByLabel('Add targets').fill('example.com\n!pay.example.com')
    await tester.getByRole('button', { name: 'Add 2 targets' }).click()
    await expect(tester.getByText('Never test')).toBeVisible()

    await tester.getByRole('button', { name: 'Upload letter' }).click()
    await tester.getByLabel('Signed letter').setInputFiles({ name: 'letter.pdf', mimeType: 'application/pdf', buffer: Buffer.from('%PDF-1.4 letter') })
    await tester.getByLabel('Signed by').fill('Cleo, CTO')
    await tester.getByRole('button', { name: 'Upload', exact: true }).click()
    await expect(tester.getByText('Waiting for a lead')).toBeVisible()
  })
  const address = tester.url()

  await test.step('intrusive tools wait for a lead', async () => {
    await tester.getByRole('link', { name: /^Scan/ }).click()
    await tester.getByRole('link', { name: 'New scan' }).click()
    await expect(tester.getByRole('checkbox', { name: 'example.com' })).toBeChecked() // the only one in scope
    await tester.getByLabel(/Check web applications/).check()
    const blocked = tester.getByRole('list', { name: 'Will not run' })
    await expect(blocked.getByText(/needs confirmed authorization/)).toHaveCount(3)
    await expect(tester.getByRole('list', { name: 'Will run' }).getByText('katana')).toBeVisible()
  })

  const lead = await signIn(browser, 'lee')
  await lead.goto(address)
  await lead.getByRole('button', { name: 'Confirm', exact: true }).click()
  await lead.getByRole('dialog').getByRole('button', { name: 'Confirm', exact: true }).click()
  await expect(lead.getByText('Confirmed', { exact: true }).first()).toBeVisible()
  await lead.getByLabel('Add a person').selectOption({ label: 'Carl (Client)' })
  await expect(lead.getByRole('button', { name: 'Remove carl' })).toBeVisible()

  await test.step('scan with live output', async () => {
    await tester.reload()
    await tester.getByLabel(/Find what is exposed/).uncheck()
    await tester.getByText('Choose single tools').click()
    await tester.getByLabel(/^httpx/).check()
    await tester.getByLabel(/^ffuf/).check()
    await tester.getByLabel(/^nuclei/).check()
    await tester.getByLabel('Add another target').fill('pay.example.com')
    await tester.getByRole('button', { name: 'Add', exact: true }).click()
    await expect(tester.getByText(/overlaps the exclusion/)).toBeVisible()
    await expect(tester.getByRole('button', { name: 'Start scan' })).toBeDisabled()
    await tester.getByRole('button', { name: 'Remove pay.example.com' }).click()
    await tester.getByLabel('Add another target').fill('www.example.com')
    await tester.keyboard.press('Enter')
    await tester.getByRole('button', { name: 'Start scan' }).click()
    await expect(tester.getByRole('log')).toContainText('running nuclei', { timeout: 20_000 })
    await expect(tester.getByText('Failed', { exact: true })).toBeVisible({ timeout: 20_000 })
  })

  await test.step('run a refused tool again slower', async () => {
    const tools = tester.getByRole('list', { name: 'Tools' })
    await expect(tools.getByRole('button', { name: /nuclei Done/ })).toBeVisible()
    await tools.getByRole('button', { name: /ffuf Site refused requests/ }).click()
    await tester.getByRole('button', { name: 'Run again slower' }).click()
    await tester.getByRole('dialog').getByRole('button', { name: 'Continue' }).click()
    await expect(tester.getByText('Completed', { exact: true })).toBeVisible({ timeout: 20_000 })
    await expect(tools.getByRole('button', { name: /ffuf Done/ })).toBeVisible()
    await tools.getByRole('button', { name: /nuclei Done/ }).click()
    await expect(tester.getByRole('region', { name: 'Tool' }).getByRole('link', { name: 'Exposed Git repository' })).toBeVisible()
  })

  await test.step('review', async () => {
    await tester.getByRole('link', { name: 'Review findings' }).click()
    await tester.getByRole('link', { name: /Exposed Git repository/ }).click()
    await expect(tester.getByRole('paragraph').filter({ hasText: 'The source code can be downloaded.' })).toBeVisible()
    await tester.keyboard.press('c')
    await expect(tester.getByRole('combobox', { name: 'Status' })).toHaveValue('confirmed')
    await tester.keyboard.press('u') // back to where it was
    await expect(tester.getByRole('combobox', { name: 'Status' })).toHaveValue('suggested')
    await tester.getByRole('region', { name: 'Finding', exact: true }).getByRole('button', { name: 'Confirm' }).click()
    await expect(tester.getByRole('combobox', { name: 'Status' })).toHaveValue('confirmed')
    await tester.getByRole('button', { name: /^Open/ }).click()
    await tester.getByRole('navigation', { name: 'Hosts' }).getByRole('button', { name: /example\.com/ }).click()
    await expect(tester).toHaveURL(/host=example\.com/)
    await tester.reload() // the address keeps the open finding
    await expect(tester.getByRole('heading', { name: 'Exposed Git repository' })).toBeVisible()
  })

  await test.step('report', async () => {
    await tester.getByRole('link', { name: 'Report', exact: true }).click()
    await tester.getByRole('textbox', { name: /^Summary/ }).fill('One serious problem was found.')
    await tester.getByRole('button', { name: 'Save' }).click()
    await tester.getByRole('button', { name: 'Preview' }).click()
    await expect(tester.frameLocator('iframe').getByText('One serious problem was found.')).toBeVisible()

    await lead.getByRole('link', { name: 'Report', exact: true }).click()
    await expect(lead.getByRole('textbox', { name: /^Summary/ })).toHaveValue('One serious problem was found.')
    await lead.getByRole('button', { name: 'Approve' }).click()
    await lead.getByRole('dialog').getByRole('button', { name: 'Approve' }).click()
    await expect(lead.getByRole('heading', { name: 'Approved versions' })).toBeVisible()
  })

  await test.step('client', async () => {
    const client = await signIn(browser, 'carl')
    await expect(client.getByRole('cell', { name: TITLE })).toBeVisible()
    await expect(client.getByRole('link', { name: 'Audit log' })).toHaveCount(0)
    const file = client.waitForEvent('download')
    await client.getByRole('button', { name: 'Download PDF' }).click()
    expect((await file).suggestedFilename()).toContain('client_v1')
    await client.goto(address)
    await expect(client.getByText('Page not found')).toBeVisible()
  })
})

test('pages have security headers, and the preview keeps its styles', async ({ browser, request }) => {
  for (const path of ['/', '/login', '/e/1/report']) {
    const headers = (await request.get(path)).headers()
    expect(headers['content-security-policy'], path).toContain("script-src 'self';")
    expect(headers['x-frame-options'], path).toBe('DENY')
    expect(headers['x-content-type-options'], path).toBe('nosniff')
    expect(headers['referrer-policy'], path).toBe('strict-origin-when-cross-origin')
  }
  const page = await signIn(browser, 'tess')
  await page.getByRole('link', { name: TITLE }).click()
  await page.goto(page.url().replace(/\/\w+$/, '/report'))
  await page.getByRole('button', { name: 'Preview' }).click()
  const title = page.frameLocator('iframe').locator('.cover-title')
  await expect(title).toHaveCSS('font-weight', '700')
  await expect(title).toHaveCSS('color', 'rgb(15, 23, 42)')
})

test('the vault, the audit log and signing out', async ({ browser }) => {
  const admin = await signIn(browser, 'ada')
  await admin.getByRole('button', { name: 'New engagement' }).click()
  await admin.getByLabel('Title', { exact: true }).fill('Internal test')
  await admin.getByLabel('Client', { exact: true }).fill('Globex')
  await admin.getByRole('button', { name: 'Create' }).click()
  await admin.getByRole('link', { name: 'Logins' }).click()
  await admin.getByRole('button', { name: 'Add login' }).click()
  await admin.getByLabel('Name', { exact: true }).fill('Domain user')
  await admin.getByLabel('Username').fill('jane')
  await admin.getByLabel('Password or key').fill('hunter2-hunter2')
  await admin.getByRole('button', { name: 'Save' }).click()
  await admin.getByRole('button', { name: 'Show' }).click()
  await expect(admin.getByText('hunter2-hunter2')).toBeVisible()

  await admin.getByRole('link', { name: 'Drift' }).click()
  await admin.getByRole('link', { name: 'Audit log' }).click()
  await expect(admin.getByRole('cell', { name: 'credential.reveal' })).toBeVisible()
  await admin.getByRole('button', { name: 'Check integrity' }).click()
  await expect(admin.getByText(/Nothing was changed or removed/)).toBeVisible()

  await admin.getByRole('button', { name: 'Sign out' }).click()
  await expect(admin.getByRole('heading', { name: 'Sign in to Drift' })).toBeVisible()
  await admin.goto('/audit')
  await expect(admin.getByRole('heading', { name: 'Sign in to Drift' })).toBeVisible()
})

test('fits a phone', async ({ browser }) => {
  const page = await signIn(browser, 'ada')
  await page.getByRole('link', { name: TITLE }).click()
  await page.setViewportSize({ width: 375, height: 800 })
  await expect(page).toHaveURL(/\/(setup|scans|review|report)$/) // the stage the work is in
  const base = page.url().replace(/\/\w+$/, '')
  for (const path of ['/setup', '/setup/logins', '/scans', '/review', '/targets', '/report']) {
    await page.goto(base + path)
    await expect(page.getByRole('heading').first()).toBeVisible()
    await expect(page.locator('.spinner')).toHaveCount(0)
    const wider = await page.evaluate(() => Math.max(...['.shell', '.topbar', '.content', '.statusline'].map(part => {
      const element = document.querySelector(part)!
      return element.scrollWidth - element.clientWidth
    })))
    expect(wider, path).toBeLessThanOrEqual(0)
  }
  await page.getByRole('link', { name: /^Scan/ }).click()
  await expect(page.getByRole('heading', { name: 'Scans' })).toBeVisible()
})
