import {
  useState,
} from "react";

import type {
  WalletStatus,
} from "../types";

import StatusBadge from "../components/StatusBadge";
import Icon from "../components/Icon";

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
  return value
    .trim()
    .replace(/\/+$/, "");
}

function isValidServiceUrl(
  value: string,
): boolean {
  try {
    const url =
      new URL(value);

    return (
      url.protocol === "http:" ||
      url.protocol === "https:"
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

  const [
    configError,
    setConfigError,
  ] = useState<string | null>(
    null,
  );

  const [
    savedMessage,
    setSavedMessage,
  ] = useState<string | null>(
    null,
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
          "Verifier service URL must use http:// or https://.",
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
        "Service configuration saved for this wallet session.",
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

        <h2>
          Settings
        </h2>

        <p>
          Configure demo service endpoints
          and review local wallet security.
        </p>
      </section>

      {/* F2 DEMO CONFIGURATION */}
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
              Configure the services used by
              the holder wallet for issuance
              and verification.
            </p>
          </div>

          <span
            className="settings-lock"
            aria-hidden="true"
          >
            <Icon name="settings" size={20} />
          </span>
        </div>

        <div className="configuration-note">
          <div className="configuration-note-icon">
            <Icon name="info" size={18} />
          </div>

          <p>
            These endpoints are only
            configuration values. They do
            not contain credential data,
            private keys, or proof material.
          </p>
        </div>

        <div className="service-config-list">
          <label className="form-label">
            <span>
              University Issuer
            </span>

            <input
              type="url"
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
              autoComplete="off"
            />

            <small className="field-help">
              Used for EducationCredentialV1
              issuance and issuer-definition
              authentication.
            </small>
          </label>

          <label className="form-label">
            <span>
              Employer Issuer
            </span>

            <input
              type="url"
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
              autoComplete="off"
            />

            <small className="field-help">
              Used for
              EmploymentIncomeCredentialV1
              issuance.
            </small>
          </label>

          <label className="form-label">
            <span>
              Verifier Service
            </span>

            <input
              type="url"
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
              autoComplete="off"
            />

            <small className="field-help">
              Used for verification request
              operations and presentation
              submission.
            </small>
          </label>
        </div>

        {configError && (
          <div
            className="error-box"
            role="alert"
          >
            {configError}
          </div>
        )}

        {savedMessage && (
          <div
            className="success-box"
            role="status"
          >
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
                Sensitive wallet material
                remains inside Rust.
              </p>
            </div>

            <span
              className="settings-lock"
              aria-hidden="true"
            >
              <Icon name="lock" size={20} />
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
          <Icon name="info" size={18} />
        </div>

        <div>
          <h3>
            Configuration behavior
          </h3>

          <p>
            Demo service endpoints are kept
            in application state for the
            current session. They are not
            stored in localStorage or
            sessionStorage and are not part
            of credential or proof material.
          </p>
        </div>
      </section>
    </div>
  );
}