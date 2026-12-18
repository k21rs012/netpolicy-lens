import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import type { Cell, Device, MatrixData } from "../types";

export function useMatrix(data: MatrixData, devices: Device[], onVisibleCells?: (cells: Cell[]) => void) {
  const [query, setQuery] = useState("");
  const [device, setDevice] = useState("");
  const [site, setSite] = useState("");
  const [vendor, setVendor] = useState("");
  const [networkOs, setNetworkOs] = useState("");
  const [type, setType] = useState("");
  const [vlan, setVlan] = useState("");
  const [result, setResult] = useState("");
  const deviceById = useMemo(
    () => Object.fromEntries(devices.map((d) => [d.id, d])),
    [devices],
  );
  const segments = useMemo(
    () =>
      data.segments.filter((s) => {
        const owner = deviceById[s.device];
        const text = [s.name, s.id, s.device, ...s.networks]
          .join(" ")
          .toLowerCase();
        return (
          (!query || text.includes(query.toLowerCase())) &&
          (!device || s.device === device) &&
          (!site || owner?.site === site) &&
          (!vendor || owner?.vendor === vendor) &&
          (!networkOs || owner?.network_os === networkOs) &&
          (!type || s.type === type) &&
          (!vlan || String(s.vlan_id ?? "") === vlan)
        );
      }),
    [
      data.segments,
      deviceById,
      query,
      device,
      site,
      vendor,
      networkOs,
      type,
      vlan,
    ],
  );
  const pageSize = 25;
  const [sourcePage, setSourcePage] = useState(0);
  const [destinationPage, setDestinationPage] = useState(0);
  const [pageData, setPageData] = useState<{ base: MatrixData; key: string; data: MatrixData } | null>(null);
  const [pageError, setPageError] = useState<{ key: string; message: string } | null>(null);
  const [retry, setRetry] = useState(0);
  useEffect(() => { setSourcePage(0); setDestinationPage(0); }, [query, device, site, vendor, networkOs, type, vlan]);
  const lastPage = Math.max(0, Math.ceil(segments.length / pageSize) - 1);
  const srcPage = Math.min(sourcePage, lastPage), dstPage = Math.min(destinationPage, lastPage);
  const sources = segments.slice(srcPage * pageSize, (srcPage + 1) * pageSize);
  const destinations = segments.slice(dstPage * pageSize, (dstPage + 1) * pageSize);
  const requestKey = JSON.stringify([sources.map(s => s.id), destinations.map(s => s.id)]);
  const initialMatches = !data.window || requestKey === JSON.stringify([data.window.source_ids, data.window.destination_ids]);
  const current = initialMatches ? data : pageData?.base === data && pageData.key === requestKey ? pageData.data : null;
  useEffect(() => {
    if (initialMatches || !sources.length || !destinations.length) return;
    const controller = new AbortController();
    setPageError(null);
    const [srcIds, dstIds] = JSON.parse(requestKey) as [string[], string[]];
    api.matrixWindow(data, srcIds, dstIds, controller.signal).then(value => {
      if (!controller.signal.aborted) setPageData({ base: data, key: requestKey, data: value });
    }).catch(cause => {
      if (!controller.signal.aborted) setPageError({ key: requestKey, message: String(cause.message || cause) });
    });
    return () => controller.abort();
  }, [data, requestKey, initialMatches, retry]);
  const cellByPair = useMemo(() => new Map((current?.cells || []).map(cell =>
    [JSON.stringify([cell.source, cell.destination]), cell])), [current]);
  const visibleCells = useMemo(() => {
    const [srcIds, dstIds] = JSON.parse(requestKey) as [string[], string[]];
    const srcSet = new Set(srcIds), dstSet = new Set(dstIds);
    return (current?.cells || []).filter(cell => srcSet.has(cell.source) && dstSet.has(cell.destination));
  }, [current, requestKey]);
  useEffect(() => onVisibleCells?.(visibleCells), [visibleCells, onVisibleCells]);
  const clear = () => {
    setQuery("");
    setDevice("");
    setSite("");
    setVendor("");
    setNetworkOs("");
    setType("");
    setVlan("");
    setResult("");
  };
  const active = !!(
    query ||
    device ||
    site ||
    vendor ||
    networkOs ||
    type ||
    vlan ||
    result
  );
  const sites = [
    ...new Set(devices.flatMap((d) => (d.site ? [d.site] : []))),
  ].sort();
  const vendors = [...new Set(devices.map((d) => d.vendor))].sort();
  const operatingSystems = [
    ...new Set(devices.map((d) => d.network_os)),
  ].sort();
  const types = [...new Set(data.segments.map((s) => s.type))].sort();
  const vlans = [
    ...new Set(
      data.segments.flatMap((s) => (s.vlan_id == null ? [] : [s.vlan_id])),
    ),
  ].sort((a, b) => a - b);
  return {
    query, setQuery, device, setDevice, site, setSite, vendor, setVendor, networkOs,
    setNetworkOs, type, setType, vlan, setVlan, result, setResult, clear, active, sites,
    vendors, operatingSystems, types, vlans, segments, pageSize, srcPage, dstPage, sources,
    destinations, lastPage, setSourcePage, setDestinationPage, current, pageError, requestKey,
    setRetry, cellByPair, deviceById,
  };
}
