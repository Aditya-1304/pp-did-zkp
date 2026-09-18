import {
  AlertTriangle,
  RefreshCw,
} from "lucide-react";

type ErrorStateProps = {
  title?: string;
  message: string;
  onRetry?: () => void;
  retryLabel?: string;
  compact?: boolean;
};

export default function ErrorState({
  title = "Something went wrong",
  message,
  onRetry,
  retryLabel = "Try Again",
  compact = false,
}: ErrorStateProps) {
  return (
    <div
      className={`error-state ${
        compact ? "error-state-compact" : ""
      }`}
      role="alert"
      aria-live="assertive"
    >
      <div className="error-state-icon">
        <AlertTriangle size={20} />
      </div>

      <div className="error-state-content">
        <strong>{title}</strong>

        <p>{message}</p>

        {onRetry && (
          <button
            type="button"
            className="secondary-button error-state-retry"
            onClick={onRetry}
          >
            <RefreshCw size={15} />
            {retryLabel}
          </button>
        )}
      </div>
    </div>
  );
}