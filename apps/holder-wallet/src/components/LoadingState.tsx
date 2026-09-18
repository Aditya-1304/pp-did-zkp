type LoadingStateProps = {
  message?: string;
};

export default function LoadingState({
  message = "Loading...",
}: LoadingStateProps) {
  return (
    <div className="loading-state" role="status">
      <div className="loader" />
      <span>{message}</span>
    </div>
  );
}