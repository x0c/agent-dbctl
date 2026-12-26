import { expect, test } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const SAMPLE_TXN_SQL = `BEGIN;
SET LOCAL statement_timeout = '14s';
CREATE TEMP TABLE keep_fsm ON COMMIT DROP AS
SELECT m.*
FROM serving.fund_screen_metric m
JOIN serving.release r ON r.release_id = m.release_id
WHERE r.release_type = 'FUND_SCREEN_METRIC' AND r.is_active = true;
TRUNCATE TABLE serving.fund_screen_metric;
INSERT INTO serving.fund_screen_metric SELECT * FROM keep_fsm;
DELETE FROM serving.release WHERE release_type = 'FUND_SCREEN_METRIC' AND is_active = false;
COMMIT;`

function resolveBinary(): string {
  if (process.env.AGENT_DBCTL_E2E_BIN) {
    return path.resolve(process.env.AGENT_DBCTL_E2E_BIN)
  }
  const repoRoot = path.resolve(import.meta.dirname, '../..')
  const built = path.join(repoRoot, 'agent-dbctl')
  if (fs.existsSync(built)) {
    return built
  }
  throw new Error('Build ./agent-dbctl before running Playwright E2E.')
}

function startApprovalHarness() {
  const binPath = resolveBinary()
  const configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-dbctl-apr-e2e-'))
  const sqlitePath = path.join(configHome, 'prod.db')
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

  const runCli = (args: string[], allowNonZero = false) => {
    try {
      const out = execFileSync(binPath, [...args, '--json'], { env, encoding: 'utf8' })
      return JSON.parse(out)
    } catch (err: unknown) {
      if (allowNonZero && err && typeof err === 'object' && 'stdout' in err) {
        return JSON.parse(String((err as { stdout: string }).stdout))
      }
      throw err
    }
  }

  const started = runCli(['daemon', 'start']) as { data: { web_url: string } }
  const webUrl = started.data.web_url

  runCli([
    'db',
    'add',
    '--engine',
    'sqlite',
    '--host',
    sqlitePath,
    '--database',
    sqlitePath,
    '--system',
    'alphaforge',
    '--env',
    'prod',
    '--ref',
    'alphaforge/prod/sqlite',
    '--access-level',
    'read_write',
    '--no-workspace',
  ])

  const submit = runCli(
    [
      'exec',
      '--db',
      'alphaforge/prod/sqlite',
      '--wait=false',
      '--reason',
      'Reclaim ~10.5 GB of 334 inactive historical FUND_SCREEN_METRIC snapshots via atomic truncate-swap (keeps all active releases)',
      '--sql',
      SAMPLE_TXN_SQL,
    ],
    true,
  ) as { error?: { context?: { approval_id?: string; approval_url?: string } } }

  const approvalId = submit.error?.context?.approval_id ?? ''
  const approvalUrl = submit.error?.context?.approval_url ?? `${webUrl}/approvals/${approvalId}`

  const cleanup = () => {
    try {
      execFileSync(binPath, ['daemon', 'stop', '--json'], { env, stdio: 'ignore' })
    } catch {
      // Ignore cleanup errors.
    }
    fs.rmSync(configHome, { recursive: true, force: true })
  }

  return { webUrl, approvalId, approvalUrl, cleanup }
}

test('approval focused view is clean by default and discloses details/outline/search on demand', async ({
  page,
}) => {
  const harness = startApprovalHarness()
  const shotDir = process.env.APPROVAL_SHOT_DIR || ''

  try {
    expect(harness.approvalId).toBeTruthy()

    // Mobile dark viewport matching iPhone 15/16 (390x844)
    await page.setViewportSize({ width: 390, height: 844 })
    await page.emulateMedia({ colorScheme: 'dark' })
    await page.addInitScript(() => {
      localStorage.setItem('agent-dbctl.locale.v1', 'zh')
    })

    await page.goto(harness.approvalUrl, { waitUntil: 'networkidle' })

    // Full reason is visible (never truncated)
    await expect(
      page.getByText(
        'Reclaim ~10.5 GB of 334 inactive historical FUND_SCREEN_METRIC snapshots via atomic truncate-swap (keeps all active releases)',
      ),
    ).toBeVisible()

    // SQL is visible immediately without auto-expanded outline stealing screen height
    await expect(page.getByText('TRUNCATE TABLE serving.fund_screen_metric;')).toBeVisible()
    await expect(page.getByText('语句大纲 (7)')).toHaveCount(0)

    // No horizontal page overflow on mobile
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    )
    expect(overflow).toBeLessThanOrEqual(1)

    // Pending actions and countdown visible
    await expect(page.getByRole('button', { name: '批准并执行' })).toBeVisible()
    await expect(page.getByRole('button', { name: '拒绝' })).toBeVisible()

    if (shotDir) {
      fs.mkdirSync(shotDir, { recursive: true })
      await page.screenshot({ path: path.join(shotDir, 'mobile-dark-default.png'), animations: 'disabled' })
    }

    // Progressive disclosure: expand request details
    await page.getByRole('button', { name: '详情' }).first().click()
    await expect(page.getByText(harness.approvalId)).toBeVisible()
    if (shotDir) {
      await page.screenshot({ path: path.join(shotDir, 'mobile-dark-details.png'), animations: 'disabled' })
    }
    await page.getByRole('button', { name: '详情' }).first().click()

    // Progressive disclosure: expand outline — verify clean table parsing (no COMMIT / TABLE junk)
    await page.getByRole('button', { name: /语句大纲/ }).click()
    await expect(page.getByRole('button', { name: /#3\s+CREATE.*keep_fsm/ })).toBeVisible()
    const outlineText = await page.locator('body').innerText()
    expect(outlineText).not.toContain('keep_fsm, COMMIT')
    expect(outlineText).not.toContain('TABLE, serving.fund_screen_metric')
    if (shotDir) {
      await page.screenshot({ path: path.join(shotDir, 'mobile-dark-outline.png'), animations: 'disabled' })
    }
    await page.getByRole('button', { name: /语句大纲/ }).click()

    // Desktop light viewport (1280x800)
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.emulateMedia({ colorScheme: 'light' })
    await page.goto(harness.approvalUrl, { waitUntil: 'networkidle' })
    await expect(page.getByText('TRUNCATE TABLE serving.fund_screen_metric;')).toBeVisible()
    if (shotDir) {
      await page.screenshot({ path: path.join(shotDir, 'desktop-light-default.png'), animations: 'disabled' })
    }
  } finally {
    harness.cleanup()
  }
})
