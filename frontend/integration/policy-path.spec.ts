import { expect, test } from "@playwright/test";

const config = `version 17.15
hostname policy-edge
ip routing
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip access-group USERS in
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.0
ip access-list extended USERS
 10 permit tcp 198.51.100.0 0.0.0.255 eq 12345 host 203.0.113.10 range 400 500
 20 deny tcp any any eq 1443
 30 deny ip any any
end
`;

test("範囲を検索してPathに引き継ぎ、同じSnapshotの入口ACLを評価する", async ({ page }) => {
  const imported = await page.request.post("/api/configs/import", { multipart: {
    files: { name: "users.conf", mimeType: "text/plain", buffer: Buffer.from(config) }, snapshot_name: "Policy path",
  } });
  expect(imported.ok()).toBe(true);
  const id = (await imported.json()).snapshot_id;
  await page.goto("/");
  await page.getByLabel("解析対象Snapshot").selectOption(id);
  const panel = page.getByRole("region", { name: "設定上のACL・Policy" });
  await panel.locator("summary").click();
  await panel.getByRole("radio", { name: "すべて" }).check();
  const rows = panel.locator(".policy-rule-card");
  await expect(rows).toHaveCount(3);
  const search = panel.getByRole("searchbox");
  await search.fill("443");
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("range 400-500");
  await search.fill("198.51.100.42");
  await expect(rows).toHaveCount(1);
  await panel.getByRole("button", { name: "詳細条件" }).click();
  const port = panel.getByLabel("ポリシーのポート");
  await port.fill("501");
  await expect(rows).toHaveCount(0);
  await port.fill("443");
  await rows.getByRole("button", { name: /Pathで確認/ }).click();

  const form = page.getByRole("region", { name: "Path trace" });
  await expect(form.locator(".path-preset")).toContainText("USERS #10");
  await expect(form.getByLabel("Source IP", { exact: true })).toHaveValue("198.51.100.42");
  await expect(form.getByLabel("Destination IP", { exact: true })).toHaveValue("203.0.113.10");
  await expect(form.getByLabel("Source port")).toHaveValue("12345");
  await expect(form.getByLabel("Port", { exact: true })).toHaveValue("443");
  await expect(form.locator(".path-verdict")).toHaveCount(0);
  const reply = page.waitForResponse(r => r.url().includes("/api/reachability?"));
  await form.getByRole("button", { name: "経路を解析" }).click();
  const response = await reply;
  expect(response.status()).toBe(200);
  expect(Object.fromEntries(new URL(response.url()).searchParams)).toMatchObject({
    snapshot_id: id, src: "policy-edge-gigabitethernet0-0", dst: "policy-edge-gigabitethernet0-1",
    source_mode: "ingress", source_ip: "198.51.100.42", destination_ip: "203.0.113.10",
    source_port: "12345", port: "443", protocol: "tcp", ip_version: "4",
  });
  await expect(form.getByRole("region", { name: "入口ACLの判定" }).locator(".status")).toHaveText("許可");

  // Selecting a different rule in Topology must discard both the result and the previous inputs.
  await panel.locator("summary").click();
  await panel.getByRole("radio", { name: "拒否" }).check();
  await panel.getByRole("button", { name: /Pathで確認.*#30/ }).click();
  await expect(form.locator(".path-preset")).toContainText("USERS #30");
  await expect(form.locator(".path-verdict")).toHaveCount(0);
  for (const field of ["Source IP", "Port", "Source port", "Destination", "Destination IP"]) {
    await expect(form.getByLabel(field, { exact: true })).toHaveValue("");
  }
  await expect(form.getByRole("combobox", { name: "Protocol", exact: true })).toHaveValue("");
  await expect(form.getByRole("button", { name: "経路を解析" })).toBeDisabled();
  await expect(form.locator(".path-preset")).toContainText("プロトコルを選択");
  await form.getByRole("combobox", { name: "Protocol", exact: true }).selectOption("tcp");
  await expect(form.locator(".path-preset")).not.toContainText("プロトコルを選択");
  await expect(form.locator(".path-preset")).toContainText("宛先セグメントを選択");

  // With no search, an ACL range must remain visible without inventing a host or port.
  await panel.getByRole("radio", { name: "許可" }).check();
  await panel.getByRole("button", { name: /Pathで確認.*#10/ }).click();
  await expect(form.getByLabel("Port", { exact: true })).toHaveValue("");
  await expect(form.getByLabel("Source IP", { exact: true })).toHaveValue("");
  await expect(form.locator(".path-preset")).toContainText("range 400-500");
  await expect(form.locator(".path-preset")).toContainText("198.51.100.0/24");
  await form.getByLabel("Port", { exact: true }).fill("400");
  await expect(form.locator(".path-preset")).not.toContainText("range 400-500");
  await form.getByRole("button", { name: "初期値に戻す" }).click();
  await expect(form.locator(".path-preset")).toHaveCount(0);
  await expect(form.getByLabel("Port", { exact: true })).toHaveValue("443");
});
