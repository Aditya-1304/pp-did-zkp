type ProofGenerationPanelProps = {
  message?: string;
};

const proofSteps = [
  "Checking credential structure",
  "Preparing education predicate",
  "Preparing income predicate",
  "Linking credentials privately",
  "Binding proof to verifier request",
  "Binding proof to nonce and audience",
];

export default function ProofGenerationPanel({
  message = "Generating compound zero-knowledge proof...",
}: ProofGenerationPanelProps) {
  return (
    <section
      className="proof-generation-panel"
      role="status"
      aria-live="polite"
      aria-busy="true"
    >
      <div className="proof-generation-header">
        <div className="proof-generation-spinner">
          <div className="loader" />
        </div>

        <div>
          <span className="section-kicker">
            ZERO-KNOWLEDGE PROOF
          </span>

          <h3>
            Generating Privacy-Preserving Proof
          </h3>

          <p>
            The holder wallet is processing the
            verification through the existing local
            Rust cryptographic flow.
          </p>
        </div>
      </div>

      <div className="proof-generation-steps">
        {proofSteps.map((step) => (
          <div
            key={step}
            className="proof-generation-step"
          >
            <span className="proof-generation-step-icon">
              ✓
            </span>

            <span>{step}</span>
          </div>
        ))}
      </div>

      <div className="proof-generation-current">
        <span className="proof-generation-current-dot" />

        <strong>{message}</strong>
      </div>

      <p className="proof-generation-note">
        This operation may take a moment. Do not
        close the wallet while the proof is being
        generated.
      </p>
    </section>
  );
}