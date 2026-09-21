import type {
  ReactNode,
} from "react";

type PageShellProps = {
  eyebrow?: string;
  title: string;
  description?: string;
  /** Optional page-level controls shown after the introduction text. */
  actions?: ReactNode;
  children: ReactNode;
};

export default function PageShell({
  eyebrow,
  title,
  description,
  actions,
  children,
}: PageShellProps) {
  return (
    <main className="page-shell">
      <section className="page-intro">
        {eyebrow && (
          <span className="eyebrow">
            {eyebrow}
          </span>
        )}

        <h1>{title}</h1>

        {description && (
          <p>{description}</p>
        )}

        {actions && (
          <div className="page-intro-actions">
            {actions}
          </div>
        )}
      </section>

      {children}
    </main>
  );
}
