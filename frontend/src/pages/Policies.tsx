import { PolicyList, type PolicyListProps } from "../components/PolicyRules";

export function Policies(props: PolicyListProps) {
  return (
    <section className="panel policy-rules policy-page" aria-label="ポリシー一覧">
      <PolicyList {...props} standalone />
    </section>
  );
}
