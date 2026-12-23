import { chromium, devices } from '../frontend/node_modules/playwright/index.mjs';
import { execFileSync } from 'node:child_process';
import { mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';

const [desktopShot, mobileShot] = process.argv.slice(2);
const adminToken = process.env.DAHIN_BROWSER_ADMIN_TOKEN;
const ingestToken = process.env.DAHIN_BROWSER_INGEST_TOKEN;
if (!adminToken || !ingestToken) throw new Error('Browser verification requires local admin and ingestion tokens in process environment.');
const api = 'http://127.0.0.1:8000';
const allowedOrigins = new Set(['http://127.0.0.1:5173', api]);
const browser = await chromium.launch({ headless: true, args: ['--disable-gpu'] });
const failures = [];
const result = { status: 'FAIL', panels: [], errors: [], http_errors: [], request_origins: [], update_latency_ms: null, live_sensor_to_dom_latency_ms: null, screenshots: [desktopShot, mobileShot] };
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  page.on('pageerror', error => result.errors.push(`pageerror:${error.name}`));
  page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource:')) result.errors.push(`console:${message.text().slice(0, 180)}`); });
  page.on('response', response => { if (response.url().includes('/auth/session')) result.auth_status = response.status(); });
  page.on('response', response => { if (response.status() >= 400) { try { result.http_errors.push({ path: new URL(response.url()).pathname, status: response.status() }); } catch {} } });
  page.on('request', request => {
    try { result.request_origins.push(new URL(request.url()).origin); }
    catch { result.errors.push('invalid_request_url'); }
  });
  await page.goto('http://127.0.0.1:5173', { waitUntil: 'domcontentloaded', timeout: 20000 });
  await mkdir(dirname(desktopShot), { recursive: true });
  await page.getByRole('heading', { name: 'Sign in to the dashboard' }).waitFor({ timeout: 10000 });
  await page.getByLabel('Administrator token').fill(adminToken);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.waitForTimeout(500);
  result.session_cookie_present = (await context.cookies()).some(cookie => cookie.name === 'honeypot_admin_session');
  result.visible_alert = (await page.locator('[role="alert"]').allInnerTexts()).join(' ').slice(0, 300);
  result.visible_headings = await page.locator('h1,h2').allInnerTexts();
  await page.getByLabel('Main navigation').waitFor({ timeout: 15000 });

  for (const heading of ['Telemetry & alerts', 'Sensor heartbeat', 'Cowrie activity', 'Incidents', 'Attacker behavior profiles']) {
    await page.getByRole('heading', { name: heading, exact: true }).waitFor({ timeout: 15000 });
    result.panels.push(heading);
  }
  result.rendered_counts = {
    live_events: await page.locator('.live-telemetry-panel .live-event-list').first().locator('li').count(),
    cowrie_events: await page.locator('.cowrie-panel .incident-list li').count(),
    incident_rows: await page.locator('.incident-panel .incident-list li').count(),
    profiles: await page.locator('.behavior-panel .profile-card').count(),
  };
  if (process.env.DAHIN_BROWSER_LIVE_SENSOR_PROBE === 'true') {
    const sensorLatencies = [];
    for (let sample = 0; sample < 3; sample += 1) {
      const eventsBefore = await page.evaluate(async (apiOrigin) => {
        const response = await fetch(`${apiOrigin}/api/v1/events?limit=200`, { credentials: 'include' });
        return response.ok ? await response.json() : [];
      }, api);
      const priorEventIds = new Set(eventsBefore.map((event) => event.event_id));
      const baseline = {
        live: await page.locator('.live-telemetry-panel .live-feed-column:first-child .live-event-list li').first().textContent().catch(() => ''),
        cowrie: await page.locator('.cowrie-panel .incident-list li').first().textContent().catch(() => ''),
      };
      execFileSync('powershell.exe', [
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        `${process.cwd()}\\deploy\\realtime\\sensor-lab.ps1`, '-Command', 'probe',
      ], { stdio: 'ignore', timeout: 30000, windowsHide: true });
      await page.waitForFunction((previous) => {
        const live = document.querySelector('.live-telemetry-panel .live-feed-column:first-child .live-event-list li')?.textContent || '';
        const cowrie = document.querySelector('.cowrie-panel .incident-list li')?.textContent || '';
        return live !== previous.live && cowrie !== previous.cowrie;
      }, baseline, { timeout: 30000 });
      const newEvents = await page.evaluate(async ({ apiOrigin, priorIds }) => {
        const response = await fetch(`${apiOrigin}/api/v1/events?limit=200`, { credentials: 'include' });
        if (!response.ok) return [];
        const events = await response.json();
        return events.filter((event) => event.source_system === 'cowrie' && !priorIds.includes(event.event_id));
      }, { apiOrigin: api, priorIds: [...priorEventIds] });
      const newestSensorTimestamp = Math.max(...newEvents.map((event) => Date.parse(event.timestamp)).filter(Number.isFinite));
      if (!Number.isFinite(newestSensorTimestamp)) throw new Error('Dashboard updated but no newly persisted Cowrie event timestamp was available.');
      sensorLatencies.push(Math.max(0, Date.now() - newestSensorTimestamp));
    }
    const sortedSensorLatencies = [...sensorLatencies].sort((a, b) => a - b);
    result.live_sensor_to_dom_latency_ms = {
      samples: sensorLatencies,
      median: sortedSensorLatencies[Math.floor(sortedSensorLatencies.length / 2)],
      p95_nearest_rank: sortedSensorLatencies[Math.ceil(sortedSensorLatencies.length * 0.95) - 1],
      sample_count: sortedSensorLatencies.length,
      measurement: 'new Cowrie sensor event timestamp to authenticated dashboard DOM update; local sensor/browser clocks are assumed synchronized',
    };
    result.rendered_counts_after_sensor_probe = {
      live_events: await page.locator('.live-telemetry-panel .live-event-list').first().locator('li').count(),
      cowrie_events: await page.locator('.cowrie-panel .incident-list li').count(),
    };
  }
  await page.screenshot({ path: desktopShot, fullPage: true });

  const externalEventId = `browser-${randomUUID().replaceAll('-', '')}`;
  const acceptedAt = Date.now();
  const response = await fetch(`${api}/api/v1/telemetry/ingest`, {
    method: 'POST',
    headers: { authorization: `Bearer ${ingestToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      source_system: 'generic', sensor_id: 'dahin-browser-smoke', external_event_id: externalEventId,
      occurred_at: new Date().toISOString(), event_type: 'dahin_browser_probe', severity: 'low', attributes: { verification: true },
    }),
  });
  if (![200, 201].includes(response.status)) throw new Error(`Controlled event was rejected with HTTP ${response.status}.`);
  const responseBody = await response.json();
  if (responseBody.duplicate === true) throw new Error('Fresh browser probe unexpectedly matched a duplicate.');
  await page.getByText('dahin_browser_probe', { exact: true }).waitFor({ timeout: 10000 });
  result.update_latency_ms = Date.now() - acceptedAt;

  const mobileContext = await browser.newContext({ viewport: devices['iPhone 13'].viewport });
  const mobile = await mobileContext.newPage();
  await mobile.goto('http://127.0.0.1:5173', { waitUntil: 'domcontentloaded' });
  await mobile.getByLabel('Administrator token').fill(adminToken);
  await mobile.getByRole('button', { name: 'Sign in' }).click();
  await mobile.getByLabel('Main navigation').waitFor();
  await mobile.getByRole('button', { name: 'Open navigation' }).click();
  if (await mobile.getByLabel('Main navigation').isHidden()) throw new Error('Mobile navigation did not open.');
  const dimensions = await mobile.evaluate(() => ({ viewport: innerWidth, document: document.documentElement.scrollWidth }));
  if (dimensions.document > dimensions.viewport + 1) failures.push(`mobile horizontal overflow ${dimensions.document}/${dimensions.viewport}`);
  await mobile.screenshot({ path: mobileShot, fullPage: true });
  result.request_origins = [...new Set(result.request_origins)];
  for (const origin of result.request_origins) if (!allowedOrigins.has(origin)) failures.push(`unexpected request origin ${origin}`);
  for (const error of result.http_errors) {
    const expectedUnauthenticatedBootstrap = error.path === '/api/v1/auth/session' && error.status === 401;
    const optionalUnconfiguredNodePanel = error.path === '/api/v1/network-node/dashboard' && error.status === 503;
    if (!expectedUnauthenticatedBootstrap && !optionalUnconfiguredNodePanel) failures.push(`unexpected HTTP ${error.status} at ${error.path}`);
  }
  if (result.errors.length) failures.push(`${result.errors.length} browser errors`);
  if (failures.length) throw new Error(failures.join('; '));
  result.status = 'PASS';
  console.log(JSON.stringify(result));
} catch (error) {
  result.failure = error instanceof Error ? error.message : 'browser verification failed';
  try { result.visible_alert = (await (await browser.contexts()[0]?.pages()[0]?.locator('[role="alert"]').allInnerTexts())?.join(' ') || '').slice(0, 300); } catch {}
  console.log(JSON.stringify(result));
  process.exitCode = 1;
} finally {
  await browser.close();
}
