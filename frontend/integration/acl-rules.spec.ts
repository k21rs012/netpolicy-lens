import { expect, test } from '@playwright/test';
const config = `version 17.15
hostname acl-lab
interface GigabitEthernet0/0
 ip address dhcp
interface Port-channel1.100
 ip address 192.0.2.1 255.255.255.0
 ip access-group USERS in
ip access-list extended USERS
 10 permit ip 198.51.100.0 0.0.0.255 any
 10 deny tcp any any eq 22 log
end
`;
for (const width of [390, 1280]) test(`ACL設定をMatrixとPathで確認 ${width}`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  const response = await page.request.post('/api/configs/import', { multipart: {
    files: { name: 'acl.conf', mimeType: 'text/plain', buffer: Buffer.from(config) }, snapshot_name: 'ACL evidence',
  } });
  expect(response.ok()).toBe(true);
  const id = (await response.json()).snapshot_id;
  await page.goto('/');
  await page.getByLabel('解析対象Snapshot').selectOption(id);
  for (const path of [false, true]) {
    if (path) {
      if (width < 700) await page.getByRole('button', { name: 'メニューを開く' }).click();
      await page.getByRole('button', { name: 'Topology / Path' }).click();
    }
    if (width < 700 && await page.getByRole('button', { name: 'メニューを畳む' }).isVisible()) await page.getByRole('button', { name: 'メニューを畳む' }).click();
    const panel = page.getByRole('region', { name: '設定上のACL・Policy' });
    await panel.locator('.policy-rules-disclosure > summary').click();
    await expect(panel.locator('.policy-rule-card')).toHaveCount(1);
    await expect(panel).toContainText('198.51.100.0/24');
    await expect(panel).toContainText('any（すべて）');
    await expect(panel).toContainText('Port-channel1.100 / 受信');
    await expect(panel).toContainText('ACL番号が重複');
    await panel.getByLabel('設定ルールの動作').selectOption('');
    await expect(panel.locator('.policy-rule-card')).toHaveCount(2);
    await panel.locator('.policy-rule-card').first().locator('summary').click();
    await expect(panel.locator('pre').first()).toContainText('10 permit ip');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: `/tmp/acl-${width}-${path ? 'path' : 'matrix'}.png`, fullPage: true });
  }
});
