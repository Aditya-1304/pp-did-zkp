import {
  useState,
} from "react";

import type {
  WalletStatus,
} from "../types";

import StatusBadge from "../components/StatusBadge";

type SettingsProps = {
  status: WalletStatus;

  universityUrl: string;
  employerUrl: string;
  verifierUrl: string;

  onUniversityUrlChange: (
    value: string,
  ) => void;

  onEmployerUrlChange: (
    value: string,
  ) => void;

  onVerifierUrlChange: (
    value: string,
  ) => void;
};

function normalizeUrl(
  value: string,
): string {
  return value.trim().replace(
    /\/+$/,
    "",
  );
}

function isValidServiceUrl(
  value: string,
): boolean {
  try {
    const url =
      new URL(value);

    return (
      url.protocol ===
        "http:" ||
      url.protocol ===
        "https:"
    );
  } catch {
    return false;
  }
}

export default function Settings({
  status,
  universityUrl,
  employerUrl,
  verifierUrl,
  onUniversityUrlChange,
  onEmployerUrlChange,
  onVerifierUrlChange,
}: SettingsProps) {
  const [
    savedMessage,
    setSavedMessage,
  ] = useState<
    string | null
  >(null);

  const [
    configError,
    setConfigError,
  ] = useState<
    string | null
  >(null);

  const [
    universityDraft,
    setUniversityDraft,
  ] = useState(
    universityUrl,
  );

  const [
    employerDraft,
    setEmployerDraft,
  ] = useState(
    employerUrl,
  );

  const [
    verifierDraft,
    setVerifierDraft,
  ] = useState(
    verifierUrl,
  );

  const saveConfiguration =
    () => {
      const university =
        normalizeUrl(
          universityDraft,
        );

      const employer =
        normalizeUrl(
          employerDraft,
        );

      const verifier =
        normalizeUrl(
          verifierDraft,
        );

      if (
        !isValidServiceUrl(
          university,
        )
      ) {
        setConfigError(
          "University issuer URL must use http:// or https://.",
        );

        return;
      }

      if (
        !isValidServiceUrl(
          employer,
        )
      ) {
        setConfigError(
          "Employer issuer URL must use http:// or https://.",
        );

        return;
      }

      if (
        !isValidServiceUrl(
          verifier,
        )
      ) {
        setConfigError(
          "Verifier URL must use http:// or https://.",
        );

        return;
      }

      onUniversityUrlChange(
        university,
      );

      onEmployerUrlChange(
        employer,
      );

      onVerifierUrlChange(
        verifier,
      );

      setUniversityDraft(
        university,
      );

      setEmployerDraft(
        employer,
      );

      setVerifierDraft(
        verifier,
      );

      setConfigError(null);

      setSavedMessage(
        "Service configuration updated.",
      );

      window.setTimeout(() => {
        setSavedMessage(null);
      }, 3000);
    };

  const resetConfiguration =
    () => {
      setUniversityDraft(
        universityUrl,
      );

      setEmployerDraft(
        employerUrl,
      );

      setVerifierDraft(
        verifierUrl,
      );

      setConfigError(null);
      setSavedMessage(null);
    };

  const autoLockMinutes =
    Math.round(
      status.idle_auto_lock_seconds /
        60,
    );

  return (
    <div className="page">
      <section className="page-header">
        <span className="section-kicker">
          WALLET
        </span>

        <h2>Settings</h2>

        <p>
          Configure connected services and
          review local wallet security.
        </p>
      </section>

      <section className="settings-card service-config-card">
        <div className="settings-card-header">
          <div>
            <span className="section-kicker">
              DEMO CONFIGURATION
            </span>

            <h3>
              Connected Services
            </h3>

            <p>
              These endpoints are used by the
              holder wallet for issuance and
              verification operations.
            </p>
          </div>

          <span className="settings-lock">
            ⚙
          </span>
        </div>

        <div className="service-config-list">
          <label className="form-label">
            University Issuer

            <input
              value={
                universityDraft
              }
              onChange={(event) =>
                setUniversityDraft(
                  event.target.value,
                )
              }
              placeholder="http://127.0.0.1:8101"
              spellCheck={false}
            />

            <small className="field-help">
              Used for education credential
              issuance and issuer-definition
              authentication.
            </small>
          </label>

          <label className="form-label">
            Employer Issuer

            <input
              value={
                employerDraft
              }
              onChange={(event) =>
                setEmployerDraft(
                  event.target.value,
                )
              }
              placeholder="http://127.0.0.1:8102"
              spellCheck={false}
            />

            <small className="field-help">
              Used for employment and income
              credential issuance.
            </small>
          </label>

          <label className="form-label">
            Verifier Service

            <input
              value={
                verifierDraft
              }
              onChange={(event) =>
                setVerifierDraft(
                  event.target.value,
                )
              }
              placeholder="http://127.0.0.1:8200"
              spellCheck={false}
            />

            <small className="field-help">
              Used to create verification
              requests and submit presentations.
            </small>
          </label>
        </div>

        {configError && (
          <div className="error-box">
            {configError}
          </div>
        )}

        {savedMessage && (
          <div className="success-box">
            {savedMessage}
          </div>
        )}

        <div className="settings-actions">
          <button
            type="button"
            className="secondary-button"
            onClick={
              resetConfiguration
            }
          >
            Reset Changes
          </button>

          <button
            type="button"
            className="primary-button"
            onClick={
              saveConfiguration
            }
          >
            Save Configuration
          </button>
        </div>
      </section>

      <div className="settings-grid">
        <section className="settings-card">
          <div className="settings-card-header">
            <div>
              <h3>
                Wallet Security
              </h3>

              <p>
                Current local wallet state.
              </p>
            </div>

            <StatusBadge
              label={
                status.unlocked
                  ? "UNLOCKED"
                  : "LOCKED"
              }
              tone={
                status.unlocked
                  ? "success"
                  : "warning"
              }
            />
          </div>

          <div className="settings-list">
            <div className="settings-row">
              <span>
                Wallet exists
              </span>

              <strong>
                {status.exists
                  ? "Yes"
                  : "No"}
              </strong>
            </div>

            <div className="settings-row">
              <span>
                Wallet status
              </span>

              <strong>
                {status.unlocked
                  ? "Unlocked"
                  : "Locked"}
              </strong>
            </div>

            <div className="settings-row">
              <span>
                Idle auto-lock
              </span>

              <strong>
                {autoLockMinutes} minute
                {autoLockMinutes === 1
                  ? ""
                  : "s"}
              </strong>
            </div>
          </div>
        </section>

        <section className="settings-card">
          <div className="settings-card-header">
            <div>
              <h3>
                Privacy Boundary
              </h3>

              <p>
                Sensitive wallet material remains
                inside the Rust backend.
              </p>
            </div>

            <span className="settings-lock">
              🔒
            </span>
          </div>

          <ul className="security-list">
            <li>
              <span>✓</span>
              Wallet password is not persisted
              by the React frontend
            </li>

            <li>
              <span>✓</span>
              Holder link secret
            </li>

            <li>
              <span>✓</span>
              Raw credentials
            </li>

            <li>
              <span>✓</span>
              Private keys
            </li>

            <li>
              <span>✓</span>
              Blind-signing witness material
            </li>

            <li>
              <span>✓</span>
              Raw zero-knowledge proof bytes
            </li>
          </ul>
        </section>
      </div>

      <section className="settings-information">
        <div className="information-icon">
          i
        </div>

        <div>
          <h3>
            Configuration note
          </h3>

          <p>
            Service endpoint values are held in
            the application state and used for
            the current wallet session. They are
            not part of credential or proof
            material.
          </p>
        </div>
      </section>
    </div>
  );
}