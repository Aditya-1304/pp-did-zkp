import {
  ShieldCheck,
} from "lucide-react";

type Page =
  | "home"
  | "system"
  | "university"
  | "employer"
  | "verifier"
  | "research";

type HeaderProps = {
  currentPage: Page;
  onNavigate: (page: Page) => void;
};

const navigation: Array<{
  id: Page;
  label: string;
}> = [
  {
    id: "home",
    label: "Home",
  },
  {
    id: "system",
    label: "System",
  },
  {
    id: "university",
    label: "University",
  },
  {
    id: "employer",
    label: "Employer",
  },
  {
    id: "verifier",
    label: "Verifier",
  },
  {
    id: "research",
    label: "Research",
  },
];

export default function Header({
  currentPage,
  onNavigate,
}: HeaderProps) {
  return (
    <header className="site-header">
      <div className="site-header-inner">
        <button
          type="button"
          className="brand-button"
          onClick={() =>
            onNavigate("home")
          }
          aria-label="Go to home"
        >
          <span className="brand-mark">
            <ShieldCheck
              size={19}
              strokeWidth={2}
            />
          </span>

          <span>
            <strong>PP-DID-ZKP</strong>

            <small>
              Privacy-Preserving Identity
            </small>
          </span>
        </button>

        <nav
          className="main-navigation"
          aria-label="Main navigation"
        >
          {navigation.map((item) => (
            <button
              key={item.id}
              type="button"
              className={
                currentPage === item.id
                  ? "nav-link active"
                  : "nav-link"
              }
              onClick={() =>
                onNavigate(item.id)
              }
            >
              {item.label}
            </button>
          ))}
        </nav>
      </div>
    </header>
  );
}