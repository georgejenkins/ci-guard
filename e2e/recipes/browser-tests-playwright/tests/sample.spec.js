const { test, expect } = require('@playwright/test')

test('says hello', async ({ page }) => {
  await page.goto('/')
  await expect(page.locator('h1')).toHaveText('Hello')
})
