type StatusTone =
  | "success"
  | "danger"
  | "warning"
  | "info";

type StatusBadgeProps = {
  label: string;
  tone?: StatusTone;
};

export default function StatusBadge({
  label,
  tone = "info",
}: StatusBadgeProps) {
  return (
    <span
      className={`demo-status-badge ${tone}`}
    >
      <span className="demo-status-dot" />
      {label}
    </span>
  );
}