import { Check, X } from "lucide-react";
import type { Policy } from "../types";

export function RuleAction({ policy }: { policy: Policy }) {
  const { action, enabled } = policy;
  const disabled = enabled === false;
  const deny = action === "deny" || action === "reject";
  return (
    <>
      <span className={`rule-action ${disabled ? "disabled" : action}`}>
        {!disabled && (action === "permit" ? <Check /> : deny ? <X /> : null)}
        {action}
      </span>
      {disabled && <span className="rule-disabled">無効</span>}
    </>
  );
}
