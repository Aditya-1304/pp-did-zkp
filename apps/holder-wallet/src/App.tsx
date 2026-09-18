import {
  useCallback,
  useEffect,
  useState,
} from "react";

import {
  createVault,
  listCredentialSummaries,
  lockVault,
  touchWalletActivity,
  unlockVault,
  walletStatus,
} from "./api";

import type {
  CommandError,
  CredentialSummary,
  WalletStatus,
} from "./types";

import Dashboard from "./pages/Dashboard";
import Credentials from "./pages/Credentials";
import IssueCredential from "./pages/IssueCredential";
import Verify from "./pages/Verify";
import Settings from "./pages/Settings";

import LoadingState from "./components/LoadingState";
import ErrorState from "./components/ErrorState";
import StatusBadge from "./components/StatusBadge";

const DEFAULT_UNIVERSITY_URL =
  "http://127.0.0.1:8101";

const DEFAULT_EMPLOYER_URL =
  "http://127.0.0.1:8102";

const DEFAULT_VERIFIER_URL =
  "http://127.0.0.1:8200";

type Page =
  | "dashboard"
  | "credentials"
  | "issue"
  | "verify"
  | "settings";

function formatError(
  value: unknown,
): string {
  if (
    typeof value === "object" &&
    value !== null
  ) {
    const error =
      value as Partial<CommandError>;

    if (
      error.code &&
      error.message
    ) {
      return `${error.code}: ${error.message}`;
    }

    if (error.message) {
      return error.message;
    }
  }

  if (typeof value === "string") {
    return value;
  }

  return "The wallet operation could not be completed.";
}

type LockedWalletProps = {
  exists: boolean;
  onAuthenticated: () => Promise<void>;
};

function LockedWallet({
  exists,
  onAuthenticated,
}: LockedWalletProps) {
  const [password, setPassword] =
    useState("");

  const [confirmPassword, setConfirmPassword] =
    useState("");

  const [busy, setBusy] =
    useState(false);

  const [error, setError] =
    useState<string | null>(null);

  const submit = async () => {
    setError(null);

    if (!password) {
      setError(
        "Enter a wallet password.",
      );

      return;
    }

    if (
      !exists &&
      password !== confirmPassword
    ) {
      setError(
        "Passwords do not match.",
      );

      return;
    }

    setBusy(true);

    try {
      if (exists) {
        await unlockVault(
          password,
        );
      } else {
        await createVault(
          password,
        );
      }

      /*
       * The password exists temporarily in
       * React state only while this operation
       * is running. It is cleared immediately
       * after authentication/creation.
       *
       * It is not persisted by the frontend.
       */
      setPassword("");
      setConfirmPassword("");

      await onAuthenticated();
    } catch (value) {
      setError(
        formatError(value),
      );

      /*
       * Also clear the password if the
       * authentication attempt fails.
       */
      setPassword("");
      setConfirmPassword("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="auth-screen">
      <section className="auth-card">
        <div className="auth-brand">
          <div className="brand-mark">
            ZK
          </div>

          <div>
            <span className="eyebrow">
              PP-DID-ZKP
            </span>

            <strong>
              Holder Wallet
            </strong>
          </div>
        </div>

        <div className="auth-heading">
          <span className="section-kicker">
            LOCAL WALLET
          </span>

          <h1>
            {exists
              ? "Unlock your wallet"
              : "Create your wallet"}
          </h1>

          <p>
            Your credential material and hidden
            holder binding remain encrypted in
            the local Rust wallet.
          </p>
        </div>

        <div className="auth-security-note">
          <span>🔒</span>

          <p>
            Your password is used temporarily
            during wallet authentication and is
            cleared from the interface after the
            operation. It is not persisted by
            the React frontend.
          </p>
        </div>

        <label className="form-label">
          Wallet password

          <input
            type="password"
            autoComplete={
              exists
                ? "current-password"
                : "new-password"
            }
            value={password}
            onChange={(event) =>
              setPassword(
                event.target.value,
              )
            }
            onKeyDown={(event) => {
              if (
                event.key === "Enter"
              ) {
                void submit();
              }
            }}
            autoFocus
          />
        </label>

        {!exists && (
          <label className="form-label">
            Confirm password

            <input
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(event) =>
                setConfirmPassword(
                  event.target.value,
                )
              }
              onKeyDown={(event) => {
                if (
                  event.key === "Enter"
                ) {
                  void submit();
                }
              }}
            />
          </label>
        )}

        {error && (
          <div className="error-box">
            {error}
          </div>
        )}

        <button
          type="button"
          className="primary-button full"
          disabled={busy}
          onClick={() =>
            void submit()
          }
        >
          {busy
            ? "Working..."
            : exists
              ? "Unlock Wallet"
              : "Create Wallet"}
        </button>
      </section>
    </main>
  );
}

type NavigationProps = {
  currentPage: Page;
  onNavigate: (
    page: Page,
  ) => void;
  onLock: () => Promise<void>;
};

function Navigation({
  currentPage,
  onNavigate,
  onLock,
}: NavigationProps) {
  const items: {
    page: Page;
    label: string;
    short: string;
  }[] = [
    {
      page: "dashboard",
      label: "Dashboard",
      short: "D",
    },
    {
      page: "credentials",
      label: "Credentials",
      short: "C",
    },
    {
      page: "issue",
      label: "Obtain Credential",
      short: "+",
    },
    {
      page: "verify",
      label: "Private Verification",
      short: "ZK",
    },
    {
      page: "settings",
      label: "Settings",
      short: "S",
    },
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="brand-mark">
          ZK
        </div>

        <div>
          <strong>
            PP-DID-ZKP
          </strong>

          <span>
            Holder Wallet
          </span>
        </div>
      </div>

      <nav
        className="sidebar-nav"
        aria-label="Main navigation"
      >
        <span className="nav-section-label">
          WALLET
        </span>

        {items.map((item) => (
          <button
            type="button"
            key={item.page}
            className={
              currentPage ===
              item.page
                ? "nav-item active"
                : "nav-item"
            }
            onClick={() =>
              onNavigate(
                item.page,
              )
            }
          >
            <span className="nav-icon">
              {item.short}
            </span>

            <span>
              {item.label}
            </span>
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="sidebar-security">
          <span>🔒</span>

          <div>
            <strong>
              Local & Private
            </strong>

            <small>
              Sensitive data stays in Rust.
            </small>
          </div>
        </div>

        <button
          type="button"
          className="sidebar-lock-button"
          onClick={() =>
            void onLock()
          }
        >
          <span>↪</span>
          Lock Wallet
        </button>
      </div>
    </aside>
  );
}

function App() {
  const [status, setStatus] =
    useState<WalletStatus | null>(
      null,
    );

  const [credentials, setCredentials] =
    useState<CredentialSummary[]>(
      [],
    );

  const [page, setPage] =
    useState<Page>("dashboard");

  /*
   * F1 keeps service configuration
   * editable instead of hardcoding it
   * into individual pages.
   */
  const [
    universityUrl,
    setUniversityUrl,
  ] = useState(
    DEFAULT_UNIVERSITY_URL,
  );

  const [
    employerUrl,
    setEmployerUrl,
  ] = useState(
    DEFAULT_EMPLOYER_URL,
  );

  const [
    verifierUrl,
    setVerifierUrl,
  ] = useState(
    DEFAULT_VERIFIER_URL,
  );

  /*
   * Initialization errors are different from
   * runtime errors that occur after the wallet
   * has already been opened.
   */
  const [
    initializationError,
    setInitializationError,
  ] = useState<string | null>(
    null,
  );

  const [
    runtimeError,
    setRuntimeError,
  ] = useState<string | null>(
    null,
  );

  const refreshStatus =
  useCallback(
    async () => {
      try {
        setInitializationError(null);

        const next =
          await walletStatus();

        setStatus(next);

        if (!next.unlocked) {
          setCredentials([]);
          setRuntimeError(null);
          return;
        }

        try {
          const summaries =
            await listCredentialSummaries();

          setCredentials(
            summaries,
          );

          setRuntimeError(null);
        } catch (value) {
          setRuntimeError(
            formatError(value),
          );
        }
      } catch (value) {
        /*
         * At this point we cannot reliably
         * distinguish the previous wallet state
         * from the current one, so surface the
         * problem as a runtime/global error.
         *
         * The app remains usable if the wallet
         * state was already loaded.
         */
        if (status !== null) {
          setRuntimeError(
            formatError(value),
          );
        } else {
          setInitializationError(
            formatError(value),
          );
        }
      }
    },
    [status],
  );

  
  const refreshCredentials =
    useCallback(
      async () => {
        try {
          const summaries =
            await listCredentialSummaries();

          setCredentials(
            summaries,
          );

          setRuntimeError(null);
        } catch (value) {
          setRuntimeError(
            formatError(value),
          );
        }
      },
      [],
    );

  useEffect(() => {
    void refreshStatus();

    const timer =
      window.setInterval(
        () => {
          void refreshStatus();
        },
        5_000,
      );

    return () => {
      window.clearInterval(
        timer,
      );
    };
  }, [refreshStatus]);

  useEffect(() => {
    let lastTouch = 0;

    const reportActivity =
      () => {
        const now =
          Date.now();

        if (
          now - lastTouch <
          30_000
        ) {
          return;
        }

        lastTouch = now;

        void touchWalletActivity().catch(
          () => {
            /*
             * The wallet may already have
             * auto-locked. The status polling
             * will detect the new state.
             */
          },
        );
      };

    window.addEventListener(
      "pointerdown",
      reportActivity,
    );

    window.addEventListener(
      "keydown",
      reportActivity,
    );

    return () => {
      window.removeEventListener(
        "pointerdown",
        reportActivity,
      );

      window.removeEventListener(
        "keydown",
        reportActivity,
      );
    };
  }, []);

  const handleLock =
    async () => {
      try {
        await lockVault();

        setCredentials([]);
        setRuntimeError(null);
        setPage("dashboard");

        await refreshStatus();
      } catch (value) {
        setRuntimeError(
          formatError(value),
        );
      }
    };

  const dismissRuntimeError =
    () => {
      setRuntimeError(null);
    };

  if (!status) {
    if (initializationError) {
      return (
        <main className="center-screen">
          <ErrorState
            title="Unable to open wallet"
            message={
              initializationError
            }
            onRetry={() =>
              void refreshStatus()
            }
          />
        </main>
      );
    }

    return (
      <main className="center-screen">
        <LoadingState message="Opening wallet..." />
      </main>
    );
  }

  if (!status.unlocked) {
    return (
      <LockedWallet
        exists={status.exists}
        onAuthenticated={
          refreshStatus
        }
      />
    );
  }

  const renderPage =
    () => {
      switch (page) {
        case "credentials":
          return (
            <Credentials
              credentials={
                credentials
              }
              onNavigate={setPage}
            />
          );

        case "issue":
          return (
            <IssueCredential
              universityUrl={
                universityUrl
              }
              employerUrl={
                employerUrl
              }
              onChanged={
                refreshCredentials
              }
            />
          );

        case "verify":
          return (
            <Verify
              verifierUrl={
                verifierUrl
              }
              universityUrl={
                universityUrl
              }
              employerUrl={
                employerUrl
              }
            />
          );

        case "settings":
          return (
            <Settings
              status={status}
              universityUrl={
                universityUrl
              }
              employerUrl={
                employerUrl
              }
              verifierUrl={
                verifierUrl
              }
              onUniversityUrlChange={
                setUniversityUrl
              }
              onEmployerUrlChange={
                setEmployerUrl
              }
              onVerifierUrlChange={
                setVerifierUrl
              }
            />
          );

        case "dashboard":
        default:
          return (
            <Dashboard
              status={status}
              credentials={
                credentials
              }
              onNavigate={
                setPage
              }
            />
          );
      }
    };

  return (
    <div className="wallet-layout">
      <Navigation
        currentPage={page}
        onNavigate={setPage}
        onLock={handleLock}
      />

      <main className="wallet-main">
        <header className="wallet-topbar">
          <div>
            <span className="topbar-label">
              HOLDER WALLET
            </span>

            <strong>
              {page === "dashboard" &&
                "Dashboard"}

              {page === "credentials" &&
                "Credentials"}

              {page === "issue" &&
                "Obtain Credential"}

              {page === "verify" &&
                "Private Verification"}

              {page === "settings" &&
                "Settings"}
            </strong>
          </div>

          <div className="topbar-status">
            <StatusBadge
              label="WALLET UNLOCKED"
              tone="success"
            />
          </div>
        </header>

        {runtimeError && (
          <div
            className="global-runtime-error"
            role="alert"
          >
            <div>
              <strong>
                Wallet operation failed
              </strong>

              <span>
                {runtimeError}
              </span>
            </div>

            <button
              type="button"
              onClick={
                dismissRuntimeError
              }
              aria-label="Dismiss error"
            >
              ×
            </button>
          </div>
        )}

        <div className="wallet-content">
          {renderPage()}
        </div>
      </main>
    </div>
  );
}

export default App;