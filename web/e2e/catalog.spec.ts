import { expect, test, type Locator, type Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

interface Harness {
  binPath: string
  configHome: string
  sqlitePath: string
  webUrl: string
  env: NodeJS.ProcessEnv
  runCli: (args: string[], input?: string) => unknown
  cleanup: () => void
}

function resolveBinary(): string {
  if (process.env.AGENT_DBCTL_E2E_BIN) {
    return path.resolve(process.env.AGENT_DBCTL_E2E_BIN)
  }
  const repoRoot = path.resolve(import.meta.dirname, '../..')
  const built = path.join(repoRoot, 'agent-dbctl')
  if (fs.existsSync(built)) {
    return built
  }
  throw new Error('Set AGENT_DBCTL_E2E_BIN or build ./agent-dbctl at repo root before running E2E.')
}

function startHarness(): Harness {
  const binPath = resolveBinary()
  const configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-dbctl-e2e-'))
  const sqlitePath = path.join(configHome, 'sample.db')
  fs.writeFileSync(sqlitePath, '')

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    AGENT_DBCTL_CONFIG_HOME: configHome,
    AGENT_DBCTL_SECRET_BACKEND: 'file',
    AGENT_DBCTL_NO_BROWSER: '1',
    AGENT_DBCTL_NO_SKILL_SYNC: '1',
    AGENT_DBCTL_CONTEXT: '',
    AGENT_DBCTL_ENDPOINT: '',
    AGENT_DBCTL_TOKEN: '',
  }

  const runCli = (args: string[], input?: string) => {
    const out = execFileSync(binPath, [...args, '--json'], {
      env,
      encoding: 'utf8',
      input,
    })
    return JSON.parse(out)
  }

  const started = runCli(['daemon', 'start']) as { data: { web_url: string } }
  const webUrl = started.data.web_url

  runCli(
    [
      'db',
      'add',
      '--engine',
      'postgres',
      '--host',
      '127.0.0.1',
      '--port',
      '1',
      '--database',
      'orders',
      '--system',
      'alphaforge',
      '--env',
      'prod',
      '--ref',
      'alphaforge/prod/postgres',
      '--alias',
      'alpha-prod-pg',
      '--user',
      'alpha_ro',
      '--secret-stdin',
      '--no-workspace',
    ],
    'dummy-invalid-secret\n',
  )

  runCli([
    'db',
    'add',
    '--engine',
    'sqlite',
    '--host',
    sqlitePath,
    '--system',
    'alphaforge',
    '--env',
    'dev',
    '--ref',
    'alphaforge/dev/sample',
    '--alias',
    'local-sample',
    '--no-workspace',
  ])

  const cleanup = () => {
    try {
      runCli(['daemon', 'stop'])
    } catch {
      // Ignore already stopped daemon.
    }
    fs.rmSync(configHome, { recursive: true, force: true })
  }

  return { binPath, configHome, sqlitePath, webUrl, env, runCli, cleanup }
}

async function attachErrorTracking(page: Page) {
  const errors: string[] = []
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      errors.push(`console.error: ${msg.text()}`)
    }
  })
  page.on('pageerror', (err) => {
    errors.push(`pageerror: ${err.message}`)
  })
  return errors
}

async function readDialogFieldLabels(dialog: Locator): Promise<string[]> {
  const labels = await dialog.locator('[data-slot="form-field"] > label, label[data-slot="label"]').allTextContents()
  return labels.map((s) => s.trim()).filter(Boolean)
}

test.describe('CatalogTab — row test layout & unified Create/Edit database dialog', () => {
  let harness: Harness

  test.beforeEach(() => {
    harness = startHarness()
  })

  test.afterEach(() => {
    harness.cleanup()
  })

  test('clicking Test on an unreachable database keeps all row action buttons visible and opens error detail popover', async ({
    page,
  }) => {
    const errors = await attachErrorTracking(page)
    await page.addInitScript(() => localStorage.setItem('agent-dbctl.locale.v1', 'en'))
    await page.goto(`${harness.webUrl}/catalog`, { waitUntil: 'domcontentloaded' })

    const pgRow = page.locator('tbody tr', { hasText: 'alphaforge/prod/postgres' })
    const sqliteRow = page.locator('tbody tr', { hasText: 'alphaforge/dev/sample' })
    await expect(pgRow).toBeVisible()
    await expect(sqliteRow).toBeVisible()

    // Click Test on the failing PostgreSQL row.
    await pgRow.getByRole('button', { name: 'Test' }).click()
    await expect(pgRow.getByText(/Unreachable/)).toBeVisible({ timeout: 15_000 })

    // Verify zero horizontal overflow and all row buttons remain fully visible in container & viewport.
    for (const row of [pgRow, sqliteRow]) {
      const geometry = await row.evaluate((tr) => {
        const tc = tr.closest('[data-slot="table-container"]') as HTMLElement
        const tcRect = tc.getBoundingClientRect()
        const actionButtons = Array.from(tr.querySelectorAll('td:last-child button')).map((btn) => {
          const r = btn.getBoundingClientRect()
          return {
            text: btn.textContent?.trim() ?? '',
            visibleInContainer: r.left >= tcRect.left - 1 && r.right <= tcRect.right + 1,
            visibleInViewport: r.left >= 0 && r.right <= window.innerWidth,
            width: Math.round(r.width),
            height: Math.round(r.height),
          }
        })
        return {
          overflowPx: tc.scrollWidth - tc.clientWidth,
          actionButtons,
        }
      })

      expect(geometry.overflowPx).toBeLessThanOrEqual(1)
      expect(geometry.actionButtons.map((b) => b.text)).toEqual(['Test', 'Edit', 'Delete'])
      for (const b of geometry.actionButtons) {
        expect(b.visibleInContainer, `button ${b.text} clipped inside table container`).toBe(true)
        expect(b.visibleInViewport, `button ${b.text} pushed outside viewport`).toBe(true)
        expect(b.width).toBeGreaterThan(20)
        expect(b.height).toBeGreaterThan(20)
      }
    }

    // Verify Edit and Test buttons remain immediately clickable without scrolling.
    await sqliteRow.getByRole('button', { name: 'Test' }).click()
    await expect(sqliteRow.getByText(/\d+ms/)).toBeVisible({ timeout: 10_000 })

    // Verify progressive disclosure popover displays full error + Edit Database shortcut.
    const unreachableBtn = pgRow.getByRole('button', { name: /Inspect connection error/i })
    await expect(unreachableBtn).toBeVisible()
    await unreachableBtn.click()
    const popover = page.locator('[data-slot="popover-content"]')
    await expect(popover).toBeVisible()
    await expect(popover.locator('pre')).toContainText(/127\.0\.0\.1:1|refused|connect/i)
    await popover.getByRole('button', { name: 'Edit Database' }).click()

    const editDialog = page.getByRole('dialog')
    await expect(editDialog).toBeVisible()
    await expect(editDialog.getByRole('heading', { name: 'Edit Database' })).toBeVisible()
    expect(errors).toEqual([])
  })

  test('clicking Test causes zero horizontal column or button shift during pending, failure, and success', async ({
    page,
  }) => {
    const errors = await attachErrorTracking(page)
    await page.addInitScript(() => localStorage.setItem('agent-dbctl.locale.v1', 'zh'))
    await page.goto(`${harness.webUrl}/catalog`, { waitUntil: 'domcontentloaded' })

    const pgRow = page.locator('tbody tr', { hasText: 'alphaforge/prod/postgres' })
    const sqliteRow = page.locator('tbody tr', { hasText: 'alphaforge/dev/sample' })
    await expect(pgRow).toBeVisible()
    await expect(sqliteRow).toBeVisible()

    const snapshotTable = async () =>
      page.locator('[data-slot="table-container"]').evaluate((tc) => {
        const headers = Array.from(tc.querySelectorAll('thead th')).map((el) => {
          const r = el.getBoundingClientRect()
          return { left: r.left, width: r.width }
        })
        const rows = Array.from(tc.querySelectorAll('tbody tr')).map((tr) => ({
          cells: Array.from(tr.querySelectorAll('td')).map((td) => {
            const r = td.getBoundingClientRect()
            return { left: r.left, width: r.width }
          }),
          buttons: Array.from(tr.querySelectorAll('td:last-child button')).map((btn) => {
            const r = btn.getBoundingClientRect()
            return {
              text: btn.textContent?.trim() ?? '',
              left: r.left,
              width: r.width,
              svgCount: btn.querySelectorAll('svg').length,
            }
          }),
        }))
        return { overflowPx: tc.scrollWidth - tc.clientWidth, headers, rows }
      })

    const assertZeroShift = (
      label: string,
      base: Awaited<ReturnType<typeof snapshotTable>>,
      cur: Awaited<ReturnType<typeof snapshotTable>>,
    ) => {
      expect(cur.overflowPx, `${label}: table horizontal overflow`).toBeLessThanOrEqual(1)
      expect(cur.headers.length).toBe(base.headers.length)
      for (let i = 0; i < base.headers.length; i++) {
        expect(Math.abs(cur.headers[i].left - base.headers[i].left), `${label}: header[${i}] left shifted`).toBeLessThanOrEqual(0.5)
        expect(Math.abs(cur.headers[i].width - base.headers[i].width), `${label}: header[${i}] width shifted`).toBeLessThanOrEqual(0.5)
      }
      for (let r = 0; r < base.rows.length; r++) {
        for (let c = 0; c < base.rows[r].cells.length; c++) {
          expect(Math.abs(cur.rows[r].cells[c].left - base.rows[r].cells[c].left), `${label}: row[${r}] cell[${c}] left shifted`).toBeLessThanOrEqual(0.5)
          expect(Math.abs(cur.rows[r].cells[c].width - base.rows[r].cells[c].width), `${label}: row[${r}] cell[${c}] width shifted`).toBeLessThanOrEqual(0.5)
        }
        for (let b = 0; b < base.rows[r].buttons.length; b++) {
          expect(Math.abs(cur.rows[r].buttons[b].left - base.rows[r].buttons[b].left), `${label}: row[${r}] button[${b}] left shifted`).toBeLessThanOrEqual(0.5)
          expect(Math.abs(cur.rows[r].buttons[b].width - base.rows[r].buttons[b].width), `${label}: row[${r}] button[${b}] width shifted`).toBeLessThanOrEqual(0.5)
          expect(cur.rows[r].buttons[b].svgCount, `${label}: row[${r}] button[${b}] duplicated icon`).toBeLessThanOrEqual(1)
        }
      }
    }

    const before = await snapshotTable()

    // Hold the first /test call in-flight so we measure exact geometry DURING pending state.
    let markObserved!: () => void
    let releaseHold!: () => void
    const observed = new Promise<void>((resolve) => {
      markObserved = resolve
    })
    const hold = new Promise<void>((resolve) => {
      releaseHold = resolve
    })

    await page.route('**/api/v1/targets/*/test', async (route) => {
      markObserved()
      await hold
      await route.continue().catch(() => undefined)
    })

    try {
      const pgTestBtn = pgRow.getByRole('button', { name: '测试' })
      await pgTestBtn.click()
      await observed
      await expect(pgTestBtn).toHaveAttribute('aria-busy', 'true')

      const duringFailPending = await snapshotTable()
      assertZeroShift('during-pending-fail', before, duringFailPending)

      releaseHold()
      await page.unroute('**/api/v1/targets/*/test')
      await expect(pgRow.getByRole('button', { name: /查看 .* 的连接失败详情/ })).toBeVisible({ timeout: 15_000 })

      const afterFail = await snapshotTable()
      assertZeroShift('after-fail', before, afterFail)

      // Also test a successful probe (SQLite) for zero shift during pending and after success.
      let markOkObserved!: () => void
      let releaseOkHold!: () => void
      const okObserved = new Promise<void>((resolve) => {
        markOkObserved = resolve
      })
      const okHold = new Promise<void>((resolve) => {
        releaseOkHold = resolve
      })
      await page.route('**/api/v1/targets/*/test', async (route) => {
        markOkObserved()
        await okHold
        await route.continue().catch(() => undefined)
      })

      const sqliteTestBtn = sqliteRow.getByRole('button', { name: '测试' })
      await sqliteTestBtn.click()
      await okObserved
      await expect(sqliteTestBtn).toHaveAttribute('aria-busy', 'true')

      const duringOkPending = await snapshotTable()
      assertZeroShift('during-pending-ok', before, duringOkPending)

      releaseOkHold()
      await page.unroute('**/api/v1/targets/*/test')
      await expect(sqliteRow.getByText(/\d+ms/)).toBeVisible({ timeout: 10_000 })

      const afterOk = await snapshotTable()
      assertZeroShift('after-ok', before, afterOk)
    } finally {
      releaseHold()
      await page.unroute('**/api/v1/targets/*/test').catch(() => undefined)
    }

    expect(errors).toEqual([])
  })

  test('Create and Edit database dialogs share identical structure and persist inline edits across reload', async ({
    page,
  }) => {
    const errors = await attachErrorTracking(page)
    await page.addInitScript(() => localStorage.setItem('agent-dbctl.locale.v1', 'en'))
    await page.goto(`${harness.webUrl}/catalog`, { waitUntil: 'domcontentloaded' })
    await expect(page.getByText('alphaforge/prod/postgres')).toBeVisible()

    // 1. Inspect Create Database dialog fields (collapsed + expanded Advanced).
    await page.getByRole('button', { name: 'New' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByRole('heading', { name: 'Add Database' })).toBeVisible()
    const createMainLabels = await readDialogFieldLabels(dialog)

    await dialog.getByRole('button', { name: 'Advanced options' }).click()
    const createAllLabels = await readDialogFieldLabels(dialog)
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(dialog).toBeHidden()

    // 2. Inspect Edit Database dialog fields on the PostgreSQL row.
    const pgRow = page.locator('tbody tr', { hasText: 'alphaforge/prod/postgres' })
    await pgRow.getByRole('button', { name: 'Edit' }).click()
    await expect(dialog.getByRole('heading', { name: 'Edit Database' })).toBeVisible()
    const editMainLabels = await readDialogFieldLabels(dialog)

    // Main field structure and order MUST match Create identically.
    expect(editMainLabels).toEqual(createMainLabels)

    await dialog.getByRole('button', { name: 'Advanced options' }).click()
    const editAllLabels = await readDialogFieldLabels(dialog)
    expect(editAllLabels).toEqual(createAllLabels)

    // 3. Edit connection + credential + alias directly in the unified Edit Database dialog and persist.
    await dialog.getByLabel('Host').fill('127.0.0.1')
    await dialog.getByLabel('Port').fill('5433')
    await dialog.getByLabel('Database / Schema / DB Index').fill('orders_prod')
    await dialog.getByLabel('Username', { exact: true }).fill('alpha_rw')
    await dialog.getByLabel('Password', { exact: true }).fill('updated-secret-value')
    await dialog.getByLabel('Alias', { exact: true }).fill('alpha-pg-v2')

    await dialog.getByRole('button', { name: 'Save' }).click()
    await expect(dialog).toBeHidden()

    // Reload and verify persisted edits in both table and re-opened Edit Database dialog.
    await page.reload({ waitUntil: 'domcontentloaded' })
    const updatedRow = page.locator('tbody tr', { hasText: 'alphaforge/prod/postgres' })
    await expect(updatedRow).toContainText('alpha-pg-v2')

    await updatedRow.getByRole('button', { name: 'Edit' }).click()
    await expect(dialog.getByLabel('Port')).toHaveValue('5433')
    await expect(dialog.getByLabel('Database / Schema / DB Index')).toHaveValue('orders_prod')
    await expect(dialog.getByLabel('Username', { exact: true })).toHaveValue('alpha_rw')
    await expect(dialog.getByLabel('Password', { exact: true })).toHaveAttribute('placeholder', 'Leave blank to keep existing')
    await dialog.getByRole('button', { name: 'Advanced options' }).click()
    await expect(dialog.getByLabel('Alias', { exact: true })).toHaveValue('alpha-pg-v2')

    expect(errors).toEqual([])
  })

  test('editing connection on a shared instance isolates sibling databases', async ({ page }) => {
    const errors = await attachErrorTracking(page)
    // Add a second database sharing the same postgres instance (127.0.0.1:1).
    harness.runCli([
      'db',
      'add',
      '--engine',
      'postgres',
      '--host',
      '127.0.0.1',
      '--port',
      '1',
      '--database',
      'analytics',
      '--system',
      'alphaforge',
      '--env',
      'prod',
      '--ref',
      'alphaforge/prod/analytics',
      '--user',
      'ana_ro',
      '--no-workspace',
    ])

    await page.addInitScript(() => localStorage.setItem('agent-dbctl.locale.v1', 'en'))
    await page.goto(`${harness.webUrl}/catalog`, { waitUntil: 'domcontentloaded' })

    const firstRow = page.locator('tbody tr', { hasText: 'alphaforge/prod/postgres' })
    await firstRow.getByRole('button', { name: 'Edit' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Port').fill('5439')
    await expect(dialog.getByText(/Shared by 2 databases/i)).toBeVisible()
    await dialog.getByRole('button', { name: 'Save' }).click()
    await expect(dialog).toBeHidden()

    // Sibling target must still point to original port 1.
    const secondRow = page.locator('tbody tr', { hasText: 'alphaforge/prod/analytics' })
    await secondRow.getByRole('button', { name: 'Edit' }).click()
    await expect(dialog.getByLabel('Port')).toHaveValue('1')
    expect(errors).toEqual([])
  })

  test('zh locale, dark mode, and mobile viewport stay clean without raw i18n keys or console errors', async ({
    page,
  }) => {
    const errors = await attachErrorTracking(page)
    await page.emulateMedia({ colorScheme: 'dark' })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.addInitScript(() => localStorage.setItem('agent-dbctl.locale.v1', 'zh'))

    await page.goto(`${harness.webUrl}/catalog`, { waitUntil: 'domcontentloaded' })
    await expect(page.getByRole('heading', { name: '系统与数据库' })).toBeVisible()

    const pgRow = page.locator('tbody tr', { hasText: 'alphaforge/prod/postgres' })
    await pgRow.getByRole('button', { name: '测试' }).click()
    await expect(pgRow.getByRole('button', { name: /查看 .* 的连接失败详情/ })).toBeVisible({ timeout: 15_000 })

    // No document-level horizontal overflow on mobile 390px.
    const docOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    expect(docOverflow).toBeLessThanOrEqual(1)

    await pgRow.getByRole('button', { name: '编辑' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByRole('heading', { name: '编辑数据库' })).toBeVisible()
    const text = await dialog.innerText()
    expect(text).not.toContain('catalog.')
    expect(errors).toEqual([])
  })

  test('all console tabs share localized pagination, fixed-layout zero overflow, and clean dark mode', async ({
    page,
  }) => {
    const errors = await attachErrorTracking(page)
    await page.emulateMedia({ colorScheme: 'dark' })
    await page.setViewportSize({ width: 1280, height: 840 })
    await page.addInitScript(() => localStorage.setItem('agent-dbctl.locale.v1', 'zh'))

    for (const route of ['/catalog', '/policies', '/policies?subtab=patterns', '/policies?subtab=environments', '/audit', '/drivers', '/approvals']) {
      await page.goto(`${harness.webUrl}${route}`, { waitUntil: 'domcontentloaded' })
      await page.waitForSelector('h1', { timeout: 10_000 })
      const bodyText = await page.locator('main').innerText()
      expect(bodyText, `${route}: leaked raw English pagination`).not.toMatch(/Showing \d+–\d+ of \d+|Page \d+ of \d+/)

      const tableOverflows = await page.locator('[data-slot="table-container"]').evaluateAll((els) =>
        els.map((el) => el.scrollWidth - el.clientWidth),
      )
      for (const ov of tableOverflows) {
        expect(ov, `${route}: desktop table horizontal overflow`).toBeLessThanOrEqual(1)
      }
    }

    expect(errors).toEqual([])
  })
})
