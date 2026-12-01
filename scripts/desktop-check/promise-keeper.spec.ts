// Copied into the pinned Hermes desktop e2e directory by our CI workflow.
// Uses the full Electron app, real SDK, runtime plugin loader and Python backend.
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { startMockServer } from '../../../tests-js/scripts/mock-server'
import { writeMockProviderConfig } from '../../../tests-js/scripts/mock-provider-config'
import { waitForChatReady } from '../../../tests-js/scripts/desktop-chat-smoke'
import { buildAppEnv, createSandbox, launchDesktop } from './fixtures'
import { collectErrorBanners, expect, test } from './test'

const candidate = path.resolve(process.env.PK_CANDIDATE_ROOT!)
const python = process.env.PK_TEST_PYTHON!
const seed = path.join(candidate, 'scripts/desktop-check/seed_profile.py')

for (const strict of [false, true]) {
  test(`Promise Keeper real Electron controls (${strict ? 'strict' : 'standard'})`, async ({}, testInfo) => {
    test.setTimeout(240_000)
    const mock = await startMockServer()
    let sandbox: ReturnType<typeof createSandbox> | undefined
    let app: Awaited<ReturnType<typeof launchDesktop>>['app'] | undefined
    try {
      sandbox = createSandbox('promise-keeper')
      const home = sandbox.hermesHome
      const installed = path.join(home, 'plugins/promise-keeper')
      fs.mkdirSync(installed, { recursive: true })
      for (const name of ['__init__.py', 'plugin.yaml', 'README.md', 'LICENSE', 'promise_keeper', 'dashboard', 'desktop']) {
        fs.cpSync(path.join(candidate, name), path.join(installed, name), {
          recursive: true, filter: source => !source.includes('__pycache__'),
        })
      }
      fs.writeFileSync(path.join(home, '.promise-keeper-test-profile'), home)
      execFileSync(python, [seed, home, ...(strict ? ['--strict'] : [])])
      writeMockProviderConfig(home, mock.url, undefined, 'plugins:\n  enabled:\n    - promise-keeper\n')
      const snapshot = () => JSON.parse(execFileSync(python, [seed, home, '--show'], { encoding: 'utf8' }))
      const launched = await launchDesktop(buildAppEnv(sandbox, {
        HERMES_DESKTOP_PYTHON: python,
        OPENAI_API_KEY: 'test-only-local-mock',
      }))
      app = launched.app
      const page = launched.page
      const errors: string[] = []
      page.on('pageerror', error => errors.push(error.message))
      await waitForChatReady(page, 120_000)
      await page.evaluate(() => { window.location.hash = '#/capabilities?tab=plugins' })
      const search = page.getByPlaceholder(/search plugins/i).first()
      await search.fill('promise', { timeout: 120_000 })
      const enabled = page.getByRole('switch', { name: /^promise.?keeper$/i }).first()
      await expect(enabled).toBeVisible({ timeout: 60_000 })
      if (await enabled.getAttribute('aria-checked') !== 'true') await enabled.click()
      await expect(enabled).toHaveAttribute('aria-checked', 'true')
      await page.evaluate(() => { window.location.hash = '#/' })
      await waitForChatReady(page, 120_000)
      const showSidebar = page.getByRole('button', { name: 'Show right sidebar', exact: true })
      if (await showSidebar.isVisible()) await showSidebar.click()
      const pane = page.getByRole('region', { name: 'Promises', exact: true })
      await expect(pane).toBeVisible()
      // A single-pane zone has no tab strip. Opening the sidebar reveals it.
      await expect(pane.getByText('Promises', { exact: true })).toBeVisible()
      await expect(pane.getByText('ask before changing migrations', { exact: false })).toBeVisible()
      await expect(pane.getByText('Strict · read-only', { exact: true })).toHaveCount(strict ? 1 : 0)
      await pane.getByRole('button', { name: 'What this covers', exact: true }).click()
      await expect(pane.getByText('Not covered', { exact: true }).first()).toBeVisible()
      await pane.getByRole('button', { name: 'Turn on', exact: true }).click()
      await expect.poll(() => snapshot().rules.find((r: { id: string }) => r.id === 'R3')?.status).toBe('active')
      await pane.getByRole('button', { name: 'Details', exact: true }).first().click()
      await pane.getByRole('button', { name: 'Ask first', exact: true }).click()
      await expect.poll(() => snapshot().rules.find((r: { id: string }) => r.id === 'R1')?.action).toBe('ask')
      await pane.getByRole('button', { name: 'Block', exact: true }).click()
      await expect.poll(() => snapshot().rules.find((r: { id: string }) => r.id === 'R1')?.action).toBe('block')
      await pane.getByRole('button', { name: 'Revoke…', exact: true }).first().click()
      await pane.getByRole('button', { name: 'Keep', exact: true }).click()
      expect(snapshot().rules.find((r: { id: string }) => r.id === 'R1')?.status).toBe('active')
      await pane.getByRole('button', { name: 'Revoke…', exact: true }).first().click()
      await pane.getByRole('button', { name: 'Revoke rule', exact: true }).click()
      await expect.poll(() => snapshot().rules.find((r: { id: string }) => r.id === 'R1')?.status).toBe('revoked')
      await pane.getByRole('button', { name: 'Undo', exact: true }).click()
      await expect.poll(() => snapshot().rules.find((r: { id: string }) => r.id === 'R1')?.status).toBe('active')
      expect(snapshot().mode).toBe(strict ? 'strict' : 'standard')
      expect(errors).toEqual([])
      expect(await collectErrorBanners(page)).toEqual([])
      await page.screenshot({ path: testInfo.outputPath('promise-keeper.png'), fullPage: true })
    } finally {
      try {
        await app?.close()
      } finally {
        try {
          await mock.close()
        } finally {
          sandbox?.cleanup()
        }
      }
    }
  })
}
