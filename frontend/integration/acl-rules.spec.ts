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
    if (width < 700) await expect(page.locator(".sidebar-toggle")).toHaveAttribute("aria-expanded", "false");
    const panel = page.getByRole('region', { name: '設定上のACL・Policy' });
    await panel.locator('.policy-rules-disclosure > summary').click();
    await expect(panel.locator('.policy-rule-card')).toHaveCount(1);
    await expect(panel).toContainText('198.51.100.0/24');
    await expect(panel).toContainText('any（すべて）');
    await expect(panel).toContainText('Port-channel1.100 / 受信');
    await expect(panel).toContainText('ACL番号が重複');
    const actions = panel.getByRole('radiogroup', { name: '設定ルールの動作' });
    await expect(actions.getByRole('radio', { name: '許可' })).toBeChecked();
    await actions.getByRole('radio', { name: '拒否' }).check();
    await expect(panel.locator('.rule-action')).toHaveText('deny');
    await expect(panel.locator('.rule-endpoint').last()).toContainText('ポート 22');
    await actions.getByRole('radio', { name: 'すべて' }).check();
    await expect(panel.locator('.policy-rule-card')).toHaveCount(2);
    const source = panel.getByRole('button', { name: '設定行を見る acl.conf:9' });
    await source.click();
    await expect(source).toHaveAttribute('aria-expanded', 'true');
    await expect(panel.locator('pre').first()).toBeVisible();
    await expect(panel.locator('pre').first()).toContainText('10 permit ip');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: `/tmp/acl-${width}-${path ? 'path' : 'matrix'}.png`, fullPage: true });
  }
});

for (const width of [390, 1280]) test(`未登録の送信元IPで入口ACLを判定 ${width}`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 });
  const raw = config.replace(' 10 permit ip', ' 10 deny tcp host 198.51.100.9 any eq 443\n 20 permit ip').replace(' 10 deny tcp any any eq 22 log',' 30 deny ip any any log') + '\nip nat inside source list NAT interface GigabitEthernet0/0 overload\n';
  const response = await page.request.post('/api/configs/import', { multipart: {
    files: { name: 'entry.conf', mimeType: 'text/plain', buffer: Buffer.from(raw) }, snapshot_name: 'Remote source',
  } });
  expect(response.ok()).toBe(true);
  await page.goto('/');
  await page.getByLabel('解析対象Snapshot').selectOption((await response.json()).snapshot_id);
  if (width < 700) await page.getByRole('button', { name: 'メニューを開く' }).click();
  await page.getByRole('button', { name: 'Topology / Path' }).click();
    if (width < 700) await expect(page.locator(".sidebar-toggle")).toHaveAttribute("aria-expanded", "false");
  await page.getByLabel('Source', { exact: true }).selectOption('acl-lab-port-channel1-100');
  await page.getByLabel('Destination', { exact: true }).selectOption('acl-lab-gigabitethernet0-0');
  for (const [source, verdict] of [['198.51.100.10','許可'], ['198.51.100.9','拒否']]) {
    await page.getByLabel('Source IP', { exact: true }).fill(source);
    const reply = page.waitForResponse(r => r.url().includes('/api/reachability?'));
    await page.getByRole('button', { name: '経路を解析' }).click();
    expect((await reply).status()).toBe(200);
    const acl = page.getByRole('region', { name: '入口ACLの判定' });
    await expect(acl.locator('.status')).toHaveText(verdict);
    await expect(page.locator('.path-verdict .status')).toHaveText('不明');
    await acl.getByText('一致した設定行', { exact: true }).click();
    await expect(acl.locator('pre')).toBeVisible();
  }
  if (width === 390) await page.getByRole('switch', { name: 'ダークモード' }).click();
  await page.getByRole('region', { name: '入口ACLの判定' }).scrollIntoViewIfNeeded();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: `/tmp/remote-source-${width}.png` });
  await page.getByLabel('Source IP', { exact: true }).fill('invalid');
  await page.getByRole('button', { name: '経路を解析' }).click();
  await expect(page.locator('.diff-note.error')).toBeVisible();
  await expect(page.getByRole('region', { name: '入口ACLの判定' })).toHaveCount(0);
});

test('同名ACLのIPv6 ICMP判定と条件変更後の表示', async ({ page }) => {
  const raw = `version 17.15
hostname dual
interface GigabitEthernet1
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ip access-group LAN in
 ipv6 traffic-filter LAN in
interface GigabitEthernet2
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
ip access-list extended LAN
 10 deny ip any any
ipv6 access-list LAN
 10 permit icmp any any
 20 deny ipv6 any any
`;
  const imported = await page.request.post('/api/configs/import', { multipart: {
    files: { name: 'dual.conf', mimeType: 'text/plain', buffer: Buffer.from(raw) }, snapshot_name: 'Dual ACL',
  } });
  expect(imported.ok()).toBe(true);
  await page.goto('/');
  await page.getByLabel('解析対象Snapshot').selectOption((await imported.json()).snapshot_id);
  await page.getByRole('button', { name: 'Topology / Path' }).click();
  await page.getByLabel('Source', { exact: true }).selectOption('dual-gigabitethernet1');
  await page.getByLabel('Destination', { exact: true }).selectOption('dual-gigabitethernet2');
  await page.getByRole('combobox', { name: 'Protocol', exact: true }).selectOption('icmp');
  await page.getByLabel('IP family').selectOption('6');
  const verdict = page.locator('.path-verdict .status');
  await page.getByRole('button', { name: '経路を解析' }).click();
  await expect(verdict).toHaveText('許可');
  await page.getByLabel('IP family').selectOption('4');
  await expect(verdict).toHaveCount(0);
  await page.getByRole('button', { name: '経路を解析' }).click();
  await expect(verdict).toHaveText('拒否');
});
