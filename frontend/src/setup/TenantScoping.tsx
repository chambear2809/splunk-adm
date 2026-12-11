import { useMemo, useState } from "react";
import type { ObserverScope } from "../data/setupClient";

export function srchFilterFor(scope: string): string {
  return `scope="${scope.replace(/"/g, "")}"`;
}

export function TenantScoping({ rows }: { rows: readonly ObserverScope[] }) {
  const scopes = useMemo(() => {
    const unique = [
      ...new Set(rows.map((row) => row.scope).filter(Boolean)),
    ].sort();
    return unique.filter(
      (scope) => !/^(unknown|reserved|unmapped:)/i.test(scope),
    );
  }, [rows]);
  const [role, setRole] = useState("tenant_ops");
  const [scope, setScope] = useState(scopes[0] ?? "");
  const filter = scope ? srchFilterFor(scope) : "";
  return (
    <section className="atlas-tenant-scoping" aria-labelledby="tenant-title">
      <h2 id="tenant-title">Tenant scoping</h2>
      <p>
        Pair a Splunk role with a search filter on <code>adm_summary</code> so
        tenant viewers cannot see other scopes. Direct KV reads stay
        administrator-only when the multi-tenant overlay is installed.
      </p>
      {scopes.length === 0 ? (
        <p role="status">
          Map at least one observer scope before generating a filter.
        </p>
      ) : (
        <>
          <label>
            Role name
            <input
              value={role}
              onChange={(event) => setRole(event.target.value)}
              spellCheck={false}
            />
          </label>
          <label>
            Scope
            <select
              value={scope}
              onChange={(event) => setScope(event.target.value)}
            >
              {scopes.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </label>
          <pre>
            {`[role_${role || "tenant"}]
importRoles = adm_viewer
srchIndexesAllowed = adm_summary
srchFilter = ${filter}`}
          </pre>
        </>
      )}
    </section>
  );
}
