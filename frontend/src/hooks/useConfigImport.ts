import { useEffect, useState } from "react";
import { api } from "../api";
import type { Capability, ImportResult, ImportPreview } from "../types";

type PastedConfig = { id: number; filename: string; content: string };


export function useConfigImport(done: () => void) {
  const [mode, setMode] = useState<"files" | "paste">("files");
  const [files, setFiles] = useState<File[]>([]);
  const [name, setName] = useState(
    `snapshot-${new Date().toISOString().slice(0, 10)}`,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [pasted, setPasted] = useState<PastedConfig[]>([
    { id: 1, filename: "device-1.conf", content: "" },
  ]);
  const [preview, setPreview] = useState<ImportPreview[]>([]);
  const [overrides, setOverrides] = useState<Record<string, string>>({});
  const [sites, setSites] = useState<Record<string, string>>({});
  const [capabilities, setCapabilities] = useState<Capability[]>([]);
  const [result, setResult] = useState<ImportResult | null>(null);
  useEffect(() => {
    api
      .capabilities()
      .then((items: Capability[]) =>
        setCapabilities(items.filter((x) => x.status === "available")),
      )
      .catch(() => {});
  }, []);
  const invalidate = () => {
    setPreview([]);
    setOverrides({});
    setSites({});
    setResult(null);
  };
  const update = (id: number, field: "filename" | "content", value: string) => {
    setPasted((rows) =>
      rows.map((row) => (row.id === id ? { ...row, [field]: value } : row)),
    );
    invalidate();
  };
  const add = () => {
    setPasted((rows) => [
      ...rows,
      {
        id: Math.max(0, ...rows.map((x) => x.id)) + 1,
        filename: `device-${rows.length + 1}.conf`,
        content: "",
      },
    ]);
    invalidate();
  };
  const remove = (id: number) => {
    setPasted((rows) => rows.filter((row) => row.id !== id));
    invalidate();
  };
  const validPasted = pasted.filter((x) => x.content.trim());
  const targets = () =>
    mode === "files"
      ? files
      : validPasted.map((row, index) => {
          let filename = row.filename.trim() || `device-${index + 1}.conf`;
          if (!/\.[a-z0-9]+$/i.test(filename)) filename += `.conf`;
          return new File([row.content], filename, { type: "text/plain" });
        });
  const chooseFiles = (selected: File[]) => {
    setFiles(selected);
    invalidate();
  };
  const runPreview = async () => {
    setBusy(true);
    setError("");
    try {
      const response = await api.previewConfigs(targets());
      setPreview(response.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const submit = async () => {
    if (!preview.length) {
      await runPreview();
      return;
    }
    setBusy(true);
    setError("");
    try {
      const response = await api.importConfigs(
        targets(),
        name,
        overrides,
        sites,
      );
      if (response.errors?.length) setResult(response);
      else done();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const hasTargets =
    mode === "files" ? files.length > 0 : validPasted.length > 0;
  const needsChoice = preview.some(
    (item) => item.needs_confirmation && !overrides[item.source_file],
  );
  const disabled =
    busy || !hasTargets || !!result || (preview.length > 0 && needsChoice);
  return {
    mode, setMode, files, name, setName, busy, error, pasted, preview, overrides, setOverrides,
    sites, setSites, capabilities, result, invalidate, update, add, remove, validPasted,
    chooseFiles, submit, disabled,
  };
}
