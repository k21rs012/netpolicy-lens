import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { ReachabilityData, TopologyData } from "../types";

export function usePathAnalysis(snapshotId: string) {
  const [data, setData] = useState<TopologyData | null>(null);
  const [result, setResult] = useState<ReachabilityData | null>(null);
  const [pathIndex, setPathIndex] = useState(0);
  const [src, setSrc] = useState("");
  const [dst, setDst] = useState("");
  const [protocol, setProtocol] = useState("tcp");
  const [icmpType, setIcmpType] = useState("8");
  const [port, setPort] = useState("443");
  const [sourceIp, setSourceIp] = useState("");
  const [destinationIp, setDestinationIp] = useState("");
  const [sourcePort, setSourcePort] = useState("");
  const [ipVersion, setIpVersion] = useState("4");
  const [state, setState] = useState("new");
  const [assumeSession, setAssumeSession] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    api
      .topology(snapshotId)
      .then((value: TopologyData) => {
        setData(value);
        const segments = value.nodes.filter((n) => n.type === "segment");
        setSrc(segments[0]?.entity_id || "");
        setDst(segments[1]?.entity_id || segments[0]?.entity_id || "");
      })
      .catch((e) => setError(String(e)));
  }, []);
  const requestId = useRef(0);
  const invalidatePath = () => {
    requestId.current++;
    setResult(null);
    setError("");
    setBusy(false);
  };
  const analyze = async () => {
    if (!src || !dst) return;
    const id = ++requestId.current;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setPathIndex(0);
      const wireProtocol = protocol === "icmp" && ipVersion === "6" ? "icmpv6" : protocol;
      const response = await api.reachability(
        src, dst, wireProtocol, protocol === "icmp" ? "" : port,
        protocol === "icmp" ? "" : sourcePort, ipVersion, state, assumeSession,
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
    src, setSrc, dst, setDst, protocol, setProtocol, icmpType, setIcmpType, port, setPort,
    sourceIp, setSourceIp, destinationIp, setDestinationIp, sourcePort, setSourcePort,
    ipVersion, setIpVersion, state, setState, assumeSession, setAssumeSession, busy,
    invalidatePath, analyze, data, result, pathIndex, setPathIndex, error,
  };
}
