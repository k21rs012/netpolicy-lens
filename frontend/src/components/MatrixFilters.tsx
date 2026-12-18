import { Search, X } from "lucide-react";
import type { MatrixData, Device, Result } from "../types";
import type { useMatrix } from "../hooks/useMatrix";

export function MatrixFilters({ model, devices, data }: {
  model: ReturnType<typeof useMatrix>;
  devices: Device[];
  data: MatrixData;
}) {
  const {
    query, setQuery, device, setDevice, site, setSite, vendor, setVendor, networkOs,
    setNetworkOs, type, setType, vlan, setVlan, result, setResult, clear, active, sites,
    vendors, operatingSystems, types, vlans, segments,
  } = model;
  return (
    <div className="matrix-advanced">
      <div className="search">
        <Search />
        <input
          aria-label="Segmentを検索"
          placeholder="Segment / subnetを検索"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>
      <label>
        Device
        <select
          aria-label="デバイスで絞り込み"
          value={device}
          onChange={(e) => setDevice(e.target.value)}
        >
          <option value="">ALL</option>
          {devices.map((d) => (
            <option value={d.id} key={d.id}>
              {d.hostname}
            </option>
          ))}
        </select>
      </label>
      <label>
        Site
        <select
          aria-label="Siteで絞り込み"
          value={site}
          onChange={(e) => setSite(e.target.value)}
        >
          <option value="">ALL</option>
          {sites.map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      </label>
      <label>
        Vendor
        <select
          aria-label="ベンダーで絞り込み"
          value={vendor}
          onChange={(e) => setVendor(e.target.value)}
        >
          <option value="">ALL</option>
          {vendors.map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      </label>
      <label>
        OS
        <select
          aria-label="OSで絞り込み"
          value={networkOs}
          onChange={(e) => setNetworkOs(e.target.value)}
        >
          <option value="">ALL</option>
          {operatingSystems.map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      </label>
      <label>
        Type
        <select
          aria-label="Segment種別で絞り込み"
          value={type}
          onChange={(e) => setType(e.target.value)}
        >
          <option value="">ALL</option>
          {types.map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      </label>
      <label>
        VLAN
        <select
          aria-label="VLANで絞り込み"
          value={vlan}
          onChange={(e) => setVlan(e.target.value)}
        >
          <option value="">ALL</option>
          {vlans.map((x) => (
            <option key={x} value={x}>
              {x}
            </option>
          ))}
        </select>
      </label>
      <label>
        Result
        <select
          aria-label="判定結果で絞り込み"
          value={result}
          onChange={(e) => setResult(e.target.value)}
        >
          <option value="">ALL</option>
          {(
            [
              "ALLOW",
              "DENY",
              "PARTIAL",
              "UNKNOWN",
              "SAME_SEGMENT",
              "NO_ROUTE",
            ] as Result[]
          ).map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      </label>
      <button disabled={!active} onClick={clear}>
        <X />
        クリア
      </button>
      <span>
        {segments.length} / {data.segments.length} segments
      </span>
    </div>
  );
}
