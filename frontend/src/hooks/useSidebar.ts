import { useEffect, useRef, useState } from "react";

const preference = "netpolicy-sidebar-collapsed";

export function useSidebar() {
  const [media] = useState(() => window.matchMedia("(max-width: 900px)"));
  const [mobile, setMobile] = useState(media.matches);
  const [open, setOpen] = useState(false);
  const [compact, setCompact] = useState(() => {
    try { return localStorage.getItem(preference) === "1"; } catch { return false; }
  });
  const toggleRef = useRef<HTMLButtonElement>(null);
  const sidebarRef = useRef<HTMLElement>(null);

  useEffect(() => {
    const update = () => {
      if (media.matches && sidebarRef.current?.contains(document.activeElement)) {
        toggleRef.current?.focus({ preventScroll: true });
      }
      setOpen(false);
      setMobile(media.matches);
    };
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, [media]);

  function close() {
    setOpen(false);
    toggleRef.current?.focus({ preventScroll: true });
  }

  useEffect(() => {
    if (!open) return;
    sidebarRef.current?.querySelector<HTMLButtonElement>('[aria-current="page"]')?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") close();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  function toggle() {
    if (mobile) {
      if (open) close();
      else setOpen(true);
      return;
    }
    setCompact(!compact);
    try { localStorage.setItem(preference, compact ? "0" : "1"); } catch {}
  }

  const collapsed = mobile ? !open : compact;
  const label = collapsed ? "メニューを開く" : mobile ? "メニューを閉じる" : "メニューを畳む";
  return { mobile, open, collapsed, label, toggle, close, toggleRef, sidebarRef };
}
