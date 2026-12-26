import { expect, test } from "@playwright/test";

const file = "tokyo-campus-" + "network-".repeat(8) + "running.conf";
const address = "2001:db8:1234:5678:abcd:9876:abcd:1234/128";
const items = Array.from({ length: 28 }, (_, i) => ({
  id: String(i),
  device: i === 27 ? "gateway" : "campus",
  name: i === 27 ? "EDGE-" + "NETWORK".repeat(9) : "OFFICE",
  sequence: i + 1,
  action: i === 27 ? "reject" : i === 26 ? "jump" : "permit",
  enabled: i !== 27,
  interface: "GigabitEthernet0/1",
  direction: "in",
  ip_version: 6,
  protocol: ["icmpv6"],
  icmp_type: 0,
  src: [address],
  src_negate: i === 27,
  dst: ["any"],
  dst_ports: ["any"],
  trace: { source_file: file, line_start: 100 + i, raw_config: "rule " + (i + 1) + " " + address },
}));

for (const width of [320, 768, 1280]) {
  test(`設定ルールの件数・絞り込み・長いIPv6と設定行の表示（${width}px）`, async ({ page }) => {
    await page.setViewportSize({ width, height: 860 });
    await page.emulateMedia({ colorScheme: width === 1280 ? "light" : "dark" });
    await page.route("https://fonts.googleapis.com/**", route => route.abort());
    await page.route("**/api/**", route => {
      const path = new URL(route.request().url()).pathname;
      const json = path === "/api/policies" ? { items }
        : path === "/api/snapshots" ? []
        : path === "/api/matrix" ? { segments: [], cells: [] }
        : { items: [] };
      return route.fulfill({ json });
    });
    await page.goto("/");
    const panel = page.getByRole("region", { name: "設定上のACL・Policy" });
    await panel.locator("summary").click();
    const rules = panel.locator(".rule-main");
    await expect(rules).toHaveCount(25);
    await panel.getByRole("button", { name: "次の1件を表示" }).click();
    await expect(rules).toHaveCount(26);
    await panel.getByRole("radio", { name: "許可" }).press("ArrowRight");
    await expect(panel.getByRole("radio", { name: "拒否" })).toBeChecked();
    await expect(rules).toHaveCount(0);
    await panel.getByRole("radio", { name: "無効" }).check();
    await expect(rules).toHaveCount(1);
    for (const value of ["reject", "無効", "除外", "ICMP type 0", address]) {
      await expect(rules).toContainText(value);
    }
    const trace = panel.getByRole("button", { name: "設定行を見る" });
    await trace.click();
    await expect(panel.locator(".rule-config")).toContainText(file + ":127");
    await expect(panel.locator("pre")).toHaveText("rule 28 " + address);
    expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
    await trace.click();
    await expect(panel.locator("pre")).toBeHidden();
    await panel.getByRole("combobox", { name: "設定ルールの機器" }).selectOption("campus");
    await expect(panel.getByRole("radio", { name: "すべて" })).toHaveAccessibleDescription("27件");
    await panel.getByRole("button", { name: "すべてのルールを表示" }).click();
    await expect(rules).toHaveCount(25);
    await panel.getByRole("searchbox").fill("edge-");
    await expect(rules).toHaveCount(1);
    await expect(rules).toContainText("gateway");
    await panel.getByRole("searchbox").fill("jump");
    await expect(rules).toContainText("jump");
  });
}

test("過去のSnapshotで機器とルールを揃え、設定動作と無効状態を区別する", async ({ page }) => {
  const snapshots = ["latest", "older"].map(id => ({ id, name: id, created_at: "2026-01-01" }));
  const actions = ["jump", "continue", "return", "unknown", "restrict", "permit", "deny", "reject"];
  const requests: string[] = [];
  await page.route("https://fonts.googleapis.com/**", route => route.abort());
  await page.route("**/api/**", route => {
    const url = new URL(route.request().url());
    const id = url.searchParams.get("snapshot_id");
    const older = id === "older";
    const device = { id: "router", vendor: older ? "vyos" : "cisco", network_os: older ? "vyos" : "ios" };
    if (url.pathname === "/api/devices") requests.push(id || "missing");
    const json = url.pathname === "/api/snapshots" ? snapshots
      : url.pathname === "/api/devices" ? { items: [device] }
      : url.pathname === "/api/policies" ? { items: (older ? actions : ["deny"]).map((action, i) => ({
          ...items[i], device: device.id, action, enabled: action !== "permit",
        })) }
      : url.pathname === "/api/matrix" ? { segments: [], cells: [], snapshot_id: id }
      : { items: [] };
    return route.fulfill({ json });
  });
  await page.goto("/");
  const picker = page.getByLabel("解析対象Snapshot");
  await picker.selectOption("older");
  await page.getByRole("button", { name: "ポリシー", exact: true }).click();
  const vendor = page.getByLabel("ポリシーのベンダー");
  const os = page.getByLabel("ポリシーのOS");
  await expect(vendor.locator("option")).toHaveText(["ALL", "vyos"]);
  await vendor.selectOption("vyos");
  await os.selectOption("vyos");
  await expect(page.locator(".rule-action")).toHaveText(actions);
  await expect(page.locator(".rule-action.disabled")).toHaveText("permit");
  await expect(page.locator(".rule-disabled")).toHaveText("無効");
  await expect(page.locator(".rule-action.disabled svg")).toHaveCount(0);
  await expect(page.locator(".rule-action.deny, .rule-action.reject")).toHaveCount(2);
  await picker.selectOption("latest");
  await expect(vendor.locator("option")).toHaveText(["ALL", "cisco"]);
  await expect(os.locator("option")).toHaveText(["ALL", "ios"]);
  await expect(vendor).toHaveValue("");
  await expect(page.locator(".rule-action")).toHaveText("deny");
  expect(requests).not.toContain("missing");
});

for (const width of [320, 768, 1280]) {
  test(`ポリシー画面からIPv6の検索条件をPathに渡し、Snapshot切替時に解除する（${width}px）`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ colorScheme: width < 1000 ? "dark" : "light" });
    const snapshots = ["one", "two"].map(id => ({ id, name: id, created_at: "2026-01-01" }));
    const nodes = [2, 1].map(i => ({
      id: "segment:" + i, entity_id: "lan" + i, type: "segment", label: "LAN" + i, device: "campus",
      networks: ["2001:db8:" + i + "::/64"], subtitle: "LAN",
    }));
    const requests: URL[] = [];
    await page.route("https://fonts.googleapis.com/**", route => route.abort());
    await page.route("**/api/**", route => {
      const url = new URL(route.request().url());
      const path = url.pathname;
      const snapshot_id = url.searchParams.get("snapshot_id");
      if (path === "/api/reachability") requests.push(url);
      const json = path === "/api/policies" ? { items: [
        { ...items[0], src: ["2001:db8:1::/64"], dst: ["2001:db8:2::a/128"] }, items[27],
      ] }
        : path === "/api/snapshots" ? snapshots
        : path === "/api/topology" ? { snapshot_id, nodes, edges: [], summary: { devices: 1, segments: 2, adjacencies: 0 } }
        : path === "/api/matrix" ? { snapshot_id, segments: [], cells: [] }
        : path === "/api/reachability" ? { snapshot_id, result: "NO_ROUTE", protocol: "icmpv6", state: "new", icmp_type: 0, path: [], steps: [] }
        : { items: [] };
      return route.fulfill({ json });
    });
    await page.goto("/");
    if (width <= 900) await page.getByRole("button", { name: "メニューを開く" }).click();
    await page.getByRole("button", { name: "ポリシー", exact: true }).click();
    const panel = page.getByRole("region", { name: "ポリシー一覧" });
    if (width <= 660) await panel.getByRole("button", { name: "詳細条件" }).click();
    await panel.getByLabel("ポリシーの送信元", { exact: true }).fill("2001:0db8:1::100");
    await expect(panel.locator(".rule-main")).toHaveCount(1);
    expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
    await panel.getByRole("button", { name: /Pathで確認/ }).click();
    const form = page.getByRole("region", { name: "Path trace" });
    await expect(form.getByLabel("Source", { exact: true })).toHaveValue("lan1");
    await expect(form.getByLabel("Destination", { exact: true })).toHaveValue("lan2");
    await expect(form.getByLabel("Source IP", { exact: true })).toHaveValue("2001:db8:1::100");
    await expect(form.getByLabel("Destination IP", { exact: true })).toHaveValue("2001:db8:2::a");
    await expect(form.getByLabel("IP family")).toHaveValue("6");
    await expect(form.getByLabel("ICMP type")).toHaveValue("0");
    await expect(form.getByLabel("Port", { exact: true })).toBeDisabled();
    expect(requests).toHaveLength(0);
    await form.getByRole("button", { name: "経路を解析" }).click();
    await expect.poll(() => requests.length).toBe(1);
    const params = requests[0].searchParams;
    expect(Object.fromEntries(params)).toMatchObject({ protocol: "icmpv6", icmp_type: "0", snapshot_id: "one" });
    expect(params.has("port")).toBe(false);
    await expect(form.locator(".path-verdict")).toContainText("type:0");
    expect(await form.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
    await page.getByLabel("解析対象Snapshot").selectOption("two");
    await expect(form.getByLabel("Source IP", { exact: true })).toHaveValue("");
    await expect(form.locator(".path-preset")).toHaveCount(0);
    await expect(form.locator(".path-verdict")).toHaveCount(0);
  });
}
