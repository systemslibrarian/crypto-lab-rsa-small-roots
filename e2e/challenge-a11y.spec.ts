import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';
import { boot, scan } from './gate';

/** The accessibility gate of the exhibits, applied to the page with a finished and a stopped Challenge. */
const solution = (name: string): string =>
  readFileSync(new URL(`../python/solutions/${name}.py`, import.meta.url), 'utf8');

async function play(page: Page, source: string, ends: 'complete' | 'error'): Promise<void> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', { timeout: 120_000 });
  await expect(state).toHaveAttribute('data-state', ends, { timeout: 120_000 });
}

for (const width of [1280, 320]) {
  test(`WCAG A/AA Challenge states at ${width}px`, async ({ page }) => {
    test.setTimeout(300_000);
    await page.setViewportSize({ width, height: 900 });
    const errors: string[] = [];
    page.on('pageerror', (error) => errors.push(error.message));
    await boot(page);

    await play(page, solution('small_d'), 'complete');
    await expect(page.locator('#student-wins')).toHaveText('10');
    await expect(page.locator('#student-output')).toContainText('no convergent of e/N gives d.');
    await scan(page, 'finished Challenge with printed text');
    for (const summary of await page.locator('#challenge details:not([open]) > summary').all()) {
      if (await summary.isVisible()) await summary.click();
    }
    await scan(page, 'every part of the panel open');

    await page.locator('#student-exercise').selectOption('rsa-message-suffix');
    await scan(page, 'the second exercise');
    await play(page, 'def recover(oracle) -> bytes:\n    return oracle.reduce([["1", "2"], ["2", "4"]])\n', 'error');
    await expect(page.locator('#student-state')).toContainText('not linearly independent');
    await scan(page, 'stopped Challenge');
    expect(errors).toEqual([]);
  });
}
