import type { ReactNode } from "react";
import { pageURL } from "../app/urlState";
import { JourneyLazyEvidence } from "../JourneyLazyEvidence";

const TABS = [
  ["setup", "Setup"],
  ["data_health", "Data health"],
] as const;

/** Admin groups configuration and pipeline health behind one nav entry. */
export function AdminPage({
  tab,
  children,
}: {
  tab: (typeof TABS)[number][0];
  children: ReactNode;
}) {
  const search = typeof location === "undefined" ? "" : location.search;
  return (
    <main className="atlas-page atlas-admin">
      <div className="admin-nav">
        <h1>Admin</h1>
        <nav className="atlas-tabs" aria-label="Admin">
          {TABS.map(([id, label]) => (
            <a
              key={id}
              href={pageURL(id, new URLSearchParams(search))}
              aria-current={tab === id ? "page" : undefined}
            >
              {label}
            </a>
          ))}
        </nav>
      </div>
      {children}
      {tab === "setup" && (
        <section
          className="admin-resources-panel admin-footer-resource"
          aria-label="Additional setup resources"
        >
          <details className="admin-resources">
            <summary>Business-service ownership</summary>
            <JourneyLazyEvidence kind="ownershipImport" />
          </details>
        </section>
      )}
    </main>
  );
}
