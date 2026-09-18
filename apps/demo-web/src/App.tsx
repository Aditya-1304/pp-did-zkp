import {
  useState,
} from "react";

import Header from "./components/Header";

import Home from "./pages/Home";
import System from "./pages/System";
import UniversityIssuer from "./pages/UniversityIssuer";
import EmployerIssuer from "./pages/EmployerIssuer";
import Verifier from "./pages/Verifier";
import Research from "./pages/Research";

type Page =
  | "home"
  | "system"
  | "university"
  | "employer"
  | "verifier"
  | "research";

export default function App() {
  const [page, setPage] =
    useState<Page>("home");

  const navigate = (
    nextPage: Page,
  ) => {
    setPage(nextPage);

    window.scrollTo({
      top: 0,
      behavior: "smooth",
    });
  };

  return (
    <div className="demo-app">
      <Header
        currentPage={page}
        onNavigate={navigate}
      />

      {page === "home" && (
        <Home
          onNavigate={navigate}
        />
      )}

      {page === "system" && (
        <System />
      )}

      {page === "university" && (
        <UniversityIssuer />
      )}

      {page === "employer" && (
        <EmployerIssuer />
      )}

      {page === "verifier" && (
        <Verifier />
      )}

      {page === "research" && (
        <Research />
      )}

      <footer className="site-footer">
        <div>
          <strong>
            PP-DID-ZKP
          </strong>

          <span>
            Privacy-Preserving Decentralized
            Identity Verification
          </span>
        </div>

        <span>
          Research demonstration
        </span>
      </footer>
    </div>
  );
}