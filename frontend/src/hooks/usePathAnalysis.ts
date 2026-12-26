import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import { defaultPath, pathForRule, portProtocols, type PathConditions, type RuleSelection } from "../policyPath";
import type { ReachabilityData, TopologyData } from "../types";

export function usePathAnalysis(snapshotId: string, selection?: RuleSelection) {
  const [data, setData] = useState<TopologyData | null>(null);
  const [result, setResult] = useState<ReachabilityData | null>(null);
  const [pathIndex, setPathIndex] = useState(0);
  const [conditions, setConditions] = useState(defaultPath);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestId = useRef(0);
  useEffect(() => {
    let active = true;
    api.topology(snapshotId)
      .then(value => { if (active) setData(value); })
      .catch(e => { if (active) setError(String(e)); });
    return () => { active = false; };
  }, [snapshotId]);

  function invalidatePath() {
    requestId.current++;
    setResult(null);
    setError("");
    setBusy(false);
  }

  const segments = useMemo(() => data?.nodes.filter(n => n.type === "segment") ?? [], [data]);
  const preset = useMemo(() => selection && data
    ? pathForRule(selection.rule, selection.filters, segments.map(n => ({
        id: n.entity_id, networks: n.networks ?? [], type: n.segment_type ?? "", destinationOnly: n.destination_only,
      })))
    : undefined, [data, selection, segments]);

  useLayoutEffect(() => {
    if (!data) return;
    invalidatePath();
    const src = segments.find(n => !n.destination_only)?.entity_id ?? "";
    setConditions(preset?.conditions ?? { ...defaultPath, src, dst: segments[1]?.entity_id ?? src });
  }, [data, segments, preset]);

  function update(changes: Partial<PathConditions>) {
    invalidatePath();
    setConditions(current => ({ ...current, ...changes }));
  }

  const { src, dst, protocol, port, sourcePort, ipVersion, state, assumeSession, sourceIp, destinationIp, icmpType } = conditions;
  const ready = Boolean(src && dst && protocol && state && ipVersion);
  const usesPorts = portProtocols.includes(protocol);
  const hints = preset ? (Object.keys(preset.hints) as (keyof typeof preset.hints)[])
    .filter(field => !conditions[field] && (usesPorts || (field !== "sourcePort" && field !== "port")))
    .map(field => preset.hints[field]) : [];
  const analyze = async () => {
    if (!ready) return;
    const id = ++requestId.current;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setPathIndex(0);
      const wireProtocol = protocol === "icmp" && ipVersion === "6" ? "icmpv6" : protocol;
      const response = await api.reachability(
        src, dst, wireProtocol, usesPorts ? port : "",
        usesPorts ? sourcePort : "", ipVersion, state, assumeSession,
        sourceIp, destinationIp, protocol === "icmp" ? icmpType : "", snapshotId,
        data?.nodes.find(n => n.entity_id === src && n.type === "segment")?.segment_type === "local" ? "segment" : "ingress",
      );
      if (id === requestId.current) setResult(response);
    } catch (e) {
      if (id === requestId.current) setError(String(e));
    } finally {
      if (id === requestId.current) setBusy(false);
    }
  };
  return {
    ...conditions, update, usesPorts, ready, busy, analyze, data, segments, preset, hints, result, pathIndex, setPathIndex, error,
  };
}
