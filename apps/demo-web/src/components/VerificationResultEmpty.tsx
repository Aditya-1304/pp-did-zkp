import {
  Clock3,
  ShieldCheck,
} from "lucide-react";

export default function VerificationResultEmpty() {
  return (
    <section className="verification-result-empty">
      <div className="verification-result-empty-icon">
        <Clock3 size={30} />
      </div>

      <div>
        <span className="section-kicker">
          F13 · Verification Result
        </span>

        <h3>
          Verification result will appear here
        </h3>

        <p>
          The verifier frontend is ready to display
          the real verification result returned by
          the backend.
        </p>

        <div className="verification-result-backend-note">
          <ShieldCheck size={17} />

          <span>
            Backend not connected yet
          </span>
        </div>
      </div>
    </section>
  );
}