import { expect, test, type Page } from "@playwright/test";

const config = `version 17.15
hostname edge
interface GigabitEthernet0/0
 description OFFICE
 ip address 10.0.0.1 255.255.255.0
 ip nat inside
 ip access-group LAN in
 ip access-group TO_LAN out
interface GigabitEthernet0/1
 description WAN
 ip address 203.0.113.1 255.255.255.0
 ip nat outside
 ip access-group WAN in
ip access-list extended LAN
 10 permit ip any any
ip access-list extended WAN
 10 permit tcp any host 192.0.2.10 eq 8443
ip access-list extended TO_LAN
 10 permit tcp any host 10.0.0.10 eq 443
ip access-list standard TRANSLATE
 10 deny host 10.0.0.9
 20 permit 10.0.0.0 0.0.0.255
 30 permit 198.51.100.0 0.0.0.255
ip nat inside source list TRANSLATE interface GigabitEthernet0/1 overload
ip nat inside source static tcp 10.0.0.10 443 192.0.2.10 8443 extendable
end
`;

async function selectConfig(page: Page, raw: string) {
  const response = await page.request.post("/api/configs/import", { multipart: {
    files: { name: "ios.conf", mimeType: "text/plain", buffer: Buffer.from(raw) },
    snapshot_name: "Cisco NAT",
  } });
  expect(response.ok()).toBe(true);
  const { snapshot_id } = await response.json();
  await page.goto("/");
  await page.getByLabel("解析対象Snapshot").selectOption(snapshot_id);
}

test("IOS-XEのポート転送をMatrixとPathで照合し、入出力ACLを区別する", async ({ page }, testInfo) => {
  await selectConfig(page, config);
  await page.getByLabel("ポート", { exact: true }).fill("8443");
  const cell = page.locator('button[title^="WAN (edge) → NAT · 192.0.2.10"]');
  await expect(cell).toHaveClass(/partial/);
  await page.getByLabel("プロトコル", { exact: true }).selectOption("tcp");
  await expect(cell).toHaveClass(/allow/);
  await cell.click();
  const drawer = page.getByRole("dialog", { name: "通信判定の詳細" });
  await expect(drawer.locator(".nat-entry").first()).toContainText("10.0.0.10/32 (port 443)");
  await drawer.locator(".nat-evidence").first().getByText("NATの設定行").click();
  await expect(drawer.getByText(/ip nat inside source static/)).toBeVisible();
  await drawer.screenshot({ path: testInfo.outputPath("matrix-nat.png"), animations: "disabled" });
  await drawer.getByRole("button", { name: "詳細を閉じる" }).click();
  await page.getByRole("button", { name: "Topology / Path" }).click();
  const form = page.getByRole("region", { name: "Path trace" });
  await expect(form.getByLabel("Source", { exact: true }).locator('option[value="edge-nat-192-0-2-10"]')).toHaveCount(0);
  await form.getByLabel("Source", { exact: true }).selectOption("edge-gigabitethernet0-1");
  await form.getByLabel("Destination", { exact: true }).selectOption("edge-nat-192-0-2-10");
  await form.getByLabel("Source IP", { exact: true }).fill("198.51.100.5");
  await form.getByLabel("Port", { exact: true }).fill("8443");
  await form.getByRole("button", { name: "経路を解析" }).click();
  await expect(form.locator(".path-verdict .status")).toHaveText("許可");
  await expect(form.locator(".path-chain")).toContainText("OFFICE");
  const hop = form.locator(".hop-list");
  await expect(hop).toContainText("192.0.2.10/32 (port 8443)");
  await expect(hop).toContainText("10.0.0.10/32 (port 443)");
  await hop.getByText("NATの設定行").click();
  await expect(hop.getByText(/ip nat inside source static/)).toBeVisible();
  await hop.getByText(/転送ACLの判定/).click();
  await expect(hop.getByText(/permit tcp any host 192.0.2.10/)).toBeVisible();
  await expect(hop.getByText(/permit tcp any host 10.0.0.10/)).toBeVisible();

  await hop.screenshot({ path: testInfo.outputPath("static-pat.png"), animations: "disabled" });
  await form.getByLabel("Source", { exact: true }).selectOption("edge-gigabitethernet0-0");
  await form.getByLabel("Destination", { exact: true }).selectOption("edge-gigabitethernet0-1");
  await form.getByLabel("Source IP", { exact: true }).fill("10.0.0.11");
  await form.getByLabel("Destination IP", { exact: true }).fill("203.0.113.11");
  await form.getByRole("button", { name: "経路を解析" }).click();
  await expect(hop.locator(".nat-selector")).toContainText("NAT対象");
  await expect(hop.locator(".nat-entry")).toContainText("203.0.113.1/32");
  await expect(form.locator(".path-verdict .status")).toHaveText("部分的・未確定");
  await form.getByLabel("Source IP", { exact: true }).fill("10.0.0.9");
  await form.getByRole("button", { name: "経路を解析" }).click();
  await expect(hop.locator(".nat-selector")).toContainText("NAT対象外");
  await expect(form.locator(".path-verdict .status")).toHaveText("許可");
});

test("DHCP出口でもNAT用ACLから入口・出口を選び、経路未確定のまま根拠を表示する", async ({ page }, testInfo) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await selectConfig(page, config.replace("203.0.113.1 255.255.255.0", "dhcp"));
  const panel = page.getByRole("region", { name: "設定上のACL・Policy" });
  await panel.locator("summary").click();
  await panel.getByRole("searchbox").fill("198.51.100.42");
  const row = panel.locator(".policy-rule-card").filter({ hasText: "TRANSLATE" });
  await expect(row).toContainText("NAT対象の選択");
  await row.getByRole("button", { name: /Pathで確認/ }).click();
  const form = page.getByRole("region", { name: "Path trace" });
  await expect(form.getByLabel("Source IP", { exact: true })).toHaveValue("198.51.100.42");
  await expect(form.getByLabel("Source", { exact: true })).toHaveValue("edge-gigabitethernet0-0");
  await expect(form.getByLabel("Destination", { exact: true })).toHaveValue("edge-gigabitethernet0-1");
  await form.getByRole("combobox", { name: "Protocol", exact: true }).selectOption("tcp");
  await form.getByRole("button", { name: "経路を解析" }).click();
  const preview = form.getByRole("region", { name: "NAT対象の確認" });
  await expect(preview.locator(".nat-selector")).toContainText("TRANSLATE / Rule 30");
  await expect(preview).toContainText("DHCP");
  await expect(form.locator(".path-verdict .status")).toHaveText("不明");
  await preview.getByText("NATの設定行").click();
  await expect(preview.getByText(/30 permit 198/)).toBeVisible();
  await expect(preview.getByText(/ip nat inside source list/)).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await preview.screenshot({ path: testInfo.outputPath("mobile-dhcp.png"), animations: "disabled" });
  expect(await preview.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
});


test("ASAのobject NATでは実アドレスと実ポートでACLを評価する", async ({ page }) => {
  await selectConfig(page, `ASA Version 9.18(3)
hostname fw
interface GigabitEthernet0/0
 nameif outside
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 ip address 10.0.0.1 255.255.255.0
object network WEB
 host 10.0.0.10
access-list OUTSIDE_IN extended permit tcp any object WEB eq https
access-group OUTSIDE_IN in interface outside
object network WEB
 nat (inside,outside) static interface service tcp https 8443
`);
  await page.getByRole("button", { name: "Topology / Path" }).click();
  const form = page.getByRole("region", { name: "Path trace" });
  await form.getByLabel("Source", { exact: true }).selectOption("fw-zone-outside");
  await form.getByLabel("Destination", { exact: true }).selectOption("fw-zone-outside");
  await form.getByLabel("Source IP", { exact: true }).fill("203.0.113.20");
  await form.getByLabel("Destination IP", { exact: true }).fill("203.0.113.1");
  await form.getByLabel("Port", { exact: true }).fill("8443");
  await form.getByRole("button", { name: "経路を解析" }).click();
  await expect(form.locator(".path-verdict .status")).toHaveText("許可");
  await expect(form.locator(".nat-entry")).toContainText("10.0.0.10/32 (port 443)");
  await expect(form.locator(".hop-list")).toContainText("access-list OUTSIDE_IN extended permit");
});
