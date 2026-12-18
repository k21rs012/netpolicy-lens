import { useEffect, useState } from "react";
import { api } from "../api";
import type { DiffData, Snapshot } from "../types";

export function useSnapshotDiff(snapshots: Snapshot[]) {
  const [protocol, setProtocol] = useState("");
  const [ipVersion, setIpVersion] = useState("");
  const [port, setPort] = useState("");
  const [query, setQuery] = useState({ protocol: "", port: "", ipVersion: "" });
  const [before, setBefore] = useState("");
  const [after, setAfter] = useState("");
  const [data, setData] = useState<DiffData | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    if (snapshots.length >= 2) {
      setAfter((x) => x || snapshots[0].id);
      setBefore((x) => x || snapshots[1].id);
    }
  }, [snapshots]);
  useEffect(() => {
    const controller = new AbortController();
    setData(null);
    setError("");
    if (!before || !after || before === after) {
      setBusy(false);
      return;
    }
    setBusy(true);
    api.diff(before, after, query.protocol, query.port, controller.signal, query.ipVersion)
      .then(value => { if (!controller.signal.aborted) setData(value); })
      .catch(cause => { if (!controller.signal.aborted) setError(String(cause)); })
      .finally(() => { if (!controller.signal.aborted) setBusy(false); });
    return () => controller.abort();
  }, [before, after, query]);
  const apply = () => {
    setData(null);
    setQuery({ protocol, port, ipVersion });
  };
  return {
    protocol, setProtocol, ipVersion, setIpVersion, port, setPort, apply, before, setBefore,
    after, setAfter, data, busy, error,
  };
}
