import { expect, test } from "@playwright/test";
import { emptyFilters, filterRules, ipRange, portRanges } from "../src/policySearch";
import { pathForRule } from "../src/policyPath";
import type { Policy } from "../src/types";

const policy: Policy = {
  device: "rt", name: "WEB", id: "rt:WEB:10", sequence: 10, action: "permit",
  src: ["192.0.2.0/25"], dst: ["203.0.113.10-203.0.113.19"],
  protocol: ["tcp"], src_ports: ["gt 1023"], dst_ports: ["range 400-500"],
};

function matches(filters: Partial<typeof emptyFilters>, changes: Partial<Policy> = {}) {
  return filterRules([{ ...policy, ...changes }], new Map(), { ...emptyFilters, ...filters }).length === 1;
}

test("CIDR・IP範囲の境界、IP family、除外と任意の条件を区別する", () => {
  expect(matches({ query: "192.0.2.127" })).toBe(true);
  expect(matches({ query: "192.0.2.128" })).toBe(false);
  expect(matches({ query: "192.0.2.1" }, { src_negate: true })).toBe(false);
  expect(matches({ source: "192.0.2.1" }, { src: ["any"] })).toBe(false);
  expect(matches({ source: "any" }, { src: ["any"] })).toBe(true);
  expect(matches({ source: "any", port: "any" }, { src: ["*"], dst_ports: ["all"] })).toBe(true);
  expect(matches({ query: "any" }, { dst: ["*"] })).toBe(true);
  expect(matches({ destination: "203.0.113.19" })).toBe(true);
  expect(matches({ destination: "203.0.113.20" })).toBe(false);
  expect(matches({ destination: "203.0.113.16/28" })).toBe(true);
  expect(matches({ source: "203.0.113.12" })).toBe(false);
  expect(matches({ query: "2001:db8::a" }, { src: ["2001:0db8:0000:0000::/64"] })).toBe(true);
  expect(matches({ query: "2001:db8::a" }, { src: ["0.0.0.0/0"] })).toBe(false);
  for (const value of ["443", "192.0.2.1/33", "192.0.2.8-192.0.2.1", "2001:db8::/129", "10.1", "2001::db8::1"]) {
    expect(ipRange(value)).toBeUndefined();
  }
});

test("ポート番号と範囲は数値で比較し、送信元・宛先、演算子、サービス名を扱う", () => {
  expect(matches({ query: "443" })).toBe(true);
  expect(matches({ query: "443" }, { dst_ports: ["1443", "any"] })).toBe(false);
  expect(matches({ sourcePort: "1023" })).toBe(false);
  expect(matches({ sourcePort: "1024", port: "https" })).toBe(true);
  expect(matches({ sourcePort: "2222", port: "500-505" })).toBe(true);
  expect(matches({ port: "501-505" })).toBe(false);
  expect(matches({ port: "22" }, { dst_ports: ["eq ssh"] })).toBe(true);
  expect(matches({ port: "0" }, { dst_ports: ["lt 1"] })).toBe(true);
  expect(matches({ port: "1" }, { dst_ports: ["lt 1"] })).toBe(false);
  expect(matches({ port: "443" }, { dst_ports: ["neq 443"] })).toBe(false);
  expect(matches({ port: "65535" }, { dst_ports: ["neq 443"] })).toBe(true);
  expect(matches({ query: "#10" })).toBe(true);
  expect(matches({ query: "#1" })).toBe(false);
  for (const value of ["65536", "-1", "900-80", "range 1", "lt 0", "gt 65535"]) {
    expect(portRanges(value)).toEqual([]);
  }
});

test("候補が複数ある場合に、先頭のセグメントや既定の通信条件を使わない", () => {
  const segments = ["a", "b"].map(id => ({ id, type: "interface", networks: ["192.0.2.0/24"] }));
  const rule = { ...policy, protocol: ["tcp", "udp"], states: ["new", "related"], enabled: false, confidence: "PARTIAL" };
  const preset = pathForRule(rule, emptyFilters, segments);
  expect(preset.conditions).toMatchObject({
    src: "", dst: "", sourceIp: "", destinationIp: "", protocol: "", state: "", ipVersion: "4", port: "", sourcePort: "",
  });
  expect(preset.notes.join(" ")).toContain("無効");
  expect(preset.notes.join(" ")).toContain("未確定");
  const selected = pathForRule({ ...rule, src_segments: ["b"] }, {
    ...emptyFilters, source: "192.0.2.10", destination: "203.0.113.15", protocol: "udp", sourcePort: "2000", port: "450",
  }, segments);
  expect(selected.conditions).toMatchObject({
    src: "b", dst: "", sourceIp: "192.0.2.10", destinationIp: "203.0.113.15", protocol: "udp", port: "450", sourcePort: "2000",
  });
  const both = pathForRule({ ...policy, dst: policy.src, src_ports: policy.dst_ports }, {
    ...emptyFilters, query: "443",
  }, segments);
  expect(both.conditions.port).toBe("");
  expect(both.conditions.sourcePort).toBe("");
  const excluded = pathForRule({ ...policy, src: ["192.0.2.9/32"], src_negate: true }, emptyFilters, segments);
  expect(excluded.conditions.sourceIp).toBe("");
  const specific = pathForRule(policy, { ...emptyFilters, query: "192.0.2.9", source: "192.0.2.0/25" }, segments);
  expect(specific.conditions.sourceIp).toBe("192.0.2.9");
  const intersection = pathForRule(policy, { ...emptyFilters, query: "450", port: "440-460" }, segments);
  expect(intersection.conditions.port).toBe("450");
  const disjoint = pathForRule(policy, { ...emptyFilters, query: "450", port: "400-420" }, segments);
  expect(disjoint.conditions.port).toBe("");
});

test("複数サービスのプロトコルと両ポートの組を検索とPathで保つ", () => {
  const rule = {
    ...policy, protocol: ["tcp", "udp"], src_ports: ["1234", "2345"], dst_ports: ["443", "53"],
    services: [
      { protocol: "tcp", src_ports: ["1234"], dst_ports: ["443"] },
      { protocol: "udp", src_ports: ["2345"], dst_ports: ["53"] },
    ],
  };
  expect(matches({ protocol: "udp", port: "443" }, rule)).toBe(false);
  expect(matches({ sourcePort: "1234", port: "53" }, rule)).toBe(false);
  expect(matches({ protocol: "udp", port: "53" }, rule)).toBe(true);
  expect(pathForRule(rule, { ...emptyFilters, protocol: "udp" }, []).conditions)
    .toMatchObject({ protocol: "udp", sourcePort: "2345", port: "53" });
});
