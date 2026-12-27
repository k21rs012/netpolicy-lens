import { expect, test } from "@playwright/test";

const config = `version 15.2
hostname lab
ip routing
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
 ip access-group WEB in
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.0
ip access-list extended WEB
 10 permit tcp any any eq 443
 20 deny ip any any
`;

test("IOSとIOS-XEが僅差なら取り込み前にOSの選択を求め、手動指定を優先する", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Config Import", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "機器設定を解析" });
  await dialog.getByLabel("設定ファイルを選択").setInputFiles({
    name: "ambiguous.conf", mimeType: "text/plain", buffer: Buffer.from(config),
  });
  await dialog.getByRole("button", { name: "検出プレビュー" }).click();
  const submit = dialog.getByRole("button", { name: "Import", exact: true });
  const os = dialog.getByLabel("ambiguous.conf のNetwork OS");
  await expect(dialog).toContainText("OS未選択 1件");
  await expect(dialog).toContainText("次の候補 cisco_iosxe");
  await expect(submit).toBeDisabled();
  for (const width of [390, 1280]) {
    await page.setViewportSize({ width, height: 844 });
    await expect(os).toBeVisible();
    expect(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBeTruthy();
  }
  await os.selectOption("cisco_ios");
  await expect(submit).toBeEnabled();
  await os.selectOption("");
  await expect(submit).toBeDisabled();
  await os.selectOption("cisco_iosxe");
  await expect(dialog).not.toContainText("OS未選択");
  const imported = page.waitForResponse(response => response.url().endsWith("/api/configs/import"));
  await submit.click();
  const result = await (await imported).json();
  expect(result.results[0].parser_id).toBe("cisco_iosxe");
  await expect(dialog).toBeHidden();
});
