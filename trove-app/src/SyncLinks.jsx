import React from 'react';
import { Icon } from './icons.jsx';
import { SYNC_DIRECTIONS, cleanGroupPath, directionLabel, newSyncId, syncGraphIssues } from './syncEdges.js';

function databaseName(databases, id) {
  return (databases || []).find((database) => database.id === id)?.name || id || "database";
}

function FolderPicker({ id, label, database, value, onChange }) {
  const groups = ((database && database.groups) || [])
    .filter((group) => group.path.length > 0 && !group.recycleBin)
    .map((group) => group.path.join("/"))
    .sort((left, right) => left.localeCompare(right, undefined, { sensitivity: "base" }));
  const listId = `${id}-folders`;
  return (
    <div className="fld">
      <label htmlFor={id}>{label}</label>
      <input
        id={id} className="inp mono" value={value}
        list={listId} placeholder="Root (leave blank)"
        spellCheck="false" autoComplete="off"
        onChange={(event) => onChange(event.target.value)}
      />
      <datalist id={listId}>
        {groups.map((path) => <option key={path} value={path} />)}
      </datalist>
      {database && database.locked && (
        <div className="fld-hint">Unlock this database to choose from its folders, or type a path.</div>
      )}
    </div>
  );
}

function reportSummary(report) {
  if (!report) return "";
  if (report.error) return report.error;
  const rules = report.rules || [];
  const copied = rules.reduce((sum, rule) => sum + (rule.copied || 0), 0);
  const deleted = rules.reduce((sum, rule) => sum + (rule.deleted || 0), 0);
  const moved = rules.reduce((sum, rule) => sum + (rule.moved || 0), 0);
  const conflicts = rules.reduce((sum, rule) => sum + (rule.conflicts || 0), 0);
  if (!copied && !deleted && !moved && !conflicts) return "Already in sync.";
  const parts = [];
  if (copied) parts.push(`${copied} copied`);
  if (deleted) parts.push(`${deleted} deleted`);
  if (moved) parts.push(`${moved} moved`);
  if (conflicts) parts.push(`${conflicts} conflict${conflicts === 1 ? "" : "s"}`);
  return `Synced: ${parts.join(", ")}`;
}

function edgePreview(edges, edge, databaseNameFn) {
  const first = databaseNameFn(edge.databaseA);
  const second = databaseNameFn(edge.databaseB);
  const rules = edge.rules || [];
  return `${first} ${rules.some((rule) => rule.direction === "twoWay") ? "↔" : "→"} ${second}`;
}

function SyncEdgeModal({ edge, edges, databases, onSave, onClose }) {
  const firstId = databases[0]?.id || "";
  const secondId = (databases.find((database) => database.id !== firstId) || databases[0])?.id || "";
  const [draft, setDraft] = React.useState(() => (
    edge
      ? JSON.parse(JSON.stringify(edge))
      : {
        id: "",
        databaseA: firstId,
        databaseB: secondId,
        enabled: true,
        autoSync: true,
        rules: [{ id: "", groupA: "2FA", groupB: "2FA", direction: "twoWay" }],
      }
  ));
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const inputRef = React.useRef(null);
  React.useEffect(() => { inputRef.current && inputRef.current.focus(); }, []);

  const set = (patch) => { setDraft((current) => ({ ...current, ...patch })); setError(""); };
  const setRule = (index, patch) => {
    setDraft((current) => ({
      ...current,
      rules: current.rules.map((rule, position) => (position === index ? { ...rule, ...patch } : rule)),
    }));
    setError("");
  };
  const addRule = () => {
    setDraft((current) => ({
      ...current,
      rules: [...current.rules, { id: newSyncId("rule"), groupA: "", groupB: "", direction: "twoWay" }],
    }));
    setError("");
  };
  const removeRule = (index) => {
    setDraft((current) => ({
      ...current,
      rules: current.rules.filter((_, position) => position !== index),
    }));
    setError("");
  };
  const cleaned = {
    ...draft,
    id: draft.id || newSyncId("edge"),
    enabled: draft.enabled !== false,
    autoSync: draft.autoSync !== false,
    rules: (draft.rules || []).map((rule) => ({
      ...rule,
      id: rule.id || newSyncId("rule"),
      groupA: cleanGroupPath(rule.groupA),
      groupB: cleanGroupPath(rule.groupB),
    })),
  };
  const candidateEdges = edges.some((item) => item.id === cleaned.id)
    ? edges.map((item) => (item.id === cleaned.id ? cleaned : item))
    : [...edges, cleaned];
  const issues = syncGraphIssues(candidateEdges, databases);
  const nameA = databaseName(databases, draft.databaseA);
  const nameB = databaseName(databases, draft.databaseB);

  const save = async (event) => {
    event && event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await onSave(candidateEdges);
    } catch (e) {
      setBusy(false);
      setError(String(e));
    }
  };

  return (
    <div className="scrim center" onMouseDown={onClose}>
      <form
        role="dialog" aria-modal="true" aria-label="Sync link"
        className="modal w560" onMouseDown={(event) => event.stopPropagation()}
        onSubmit={save}
      >
        <div className="modal-head">
          <div className="mh-badge"><Icon name="link" size={18} /></div>
          <div>
            <h2>{edge ? "Edit sync link" : "New sync link"}</h2>
            <p>Sync chosen folders between two databases in the direction you choose</p>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" size={18} /></button>
        </div>
        <div className="modal-body">
          <div className="sync-dest">
            <div className="fld">
              <label htmlFor="sync-database-a">Database A</label>
              <select
                id="sync-database-a" ref={inputRef} className="inp"
                value={draft.databaseA}
                onChange={(event) => set({ databaseA: event.target.value })}
              >
                {databases.map((database) => (
                  <option key={database.id} value={database.id}>{database.name}{database.locked ? " (locked)" : ""}</option>
                ))}
              </select>
            </div>
            <div className="fld">
              <label htmlFor="sync-database-b">Database B</label>
              <select
                id="sync-database-b" className="inp"
                value={draft.databaseB}
                onChange={(event) => set({ databaseB: event.target.value })}
              >
                {databases.map((database) => (
                  <option key={database.id} value={database.id}>{database.name}{database.locked ? " (locked)" : ""}</option>
                ))}
              </select>
            </div>
          </div>

          <div className="sync-rule-list">
            <div className="fld-note">Folder rules</div>
            {draft.rules.map((rule, index) => (
              <div className="sync-rule-editor" key={rule.id || index}>
                <FolderPicker
                  id={`sync-rule-a-${index}`}
                  label={`Folder in ${nameA || "A"}`}
                  database={databases.find((database) => database.id === draft.databaseA)}
                  value={rule.groupA}
                  onChange={(value) => setRule(index, { groupA: value })}
                />
                <div className="fld">
                  <label htmlFor={`sync-rule-dir-${index}`}>Direction</label>
                  <select
                    id={`sync-rule-dir-${index}`} className="inp"
                    value={rule.direction}
                    onChange={(event) => setRule(index, { direction: event.target.value })}
                  >
                    {SYNC_DIRECTIONS.map((direction) => (
                      <option key={direction.value} value={direction.value}>{direction.label}</option>
                    ))}
                  </select>
                </div>
                <FolderPicker
                  id={`sync-rule-b-${index}`}
                  label={`Folder in ${nameB || "B"}`}
                  database={databases.find((database) => database.id === draft.databaseB)}
                  value={rule.groupB}
                  onChange={(value) => setRule(index, { groupB: value })}
                />
                <button
                  type="button" className="icon-btn sync-rule-remove"
                  aria-label={`Remove folder rule ${index + 1}`}
                  title={draft.rules.length <= 1 ? "A sync link needs at least one folder rule" : "Remove this folder rule"}
                  disabled={draft.rules.length <= 1}
                  onClick={() => removeRule(index)}
                >
                  <Icon name="trash" size={15} />
                </button>
              </div>
            ))}
            <button type="button" className="btn-ghost sync-add-rule" onClick={addRule}>
              <Icon name="plus" size={14} /> Add folder rule
            </button>
          </div>

          <div className="sync-edge-options">
            <label className="check-row">
              <input type="checkbox" checked={draft.enabled !== false} onChange={(event) => set({ enabled: event.target.checked })} />
              <span>Enabled</span>
            </label>
            <label className="check-row">
              <input type="checkbox" checked={draft.autoSync !== false} onChange={(event) => set({ autoSync: event.target.checked })} />
              <span>Sync automatically when both databases are open</span>
            </label>
          </div>

          <p className="set-note">
            One-way mirrors the source folder into the target, including removing entries that left the source.
            Two-way merges both sides; the newer edit wins a conflict and the other version stays in history.
          </p>

          {issues.length > 0 && (
            <div role="alert" className="sync-warning">
              {issues.map((issue) => <p key={issue}>{issue}</p>)}
            </div>
          )}
          {error && <div role="alert" className="att-err">{error}</div>}
        </div>
        <div className="modal-foot">
          <div className="grow" />
          <button type="button" className="btn-ghost" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={busy || issues.length > 0}>
            {busy ? "Saving…" : "Save sync link"}
          </button>
        </div>
      </form>
    </div>
  );
}

export function SyncLinks({ databases, settings, onSaveSettings, onSyncEdges }) {
  const edges = Array.isArray(settings && settings.syncEdges) ? settings.syncEdges : [];
  const [editing, setEditing] = React.useState(null);
  const [reports, setReports] = React.useState({});
  const [busy, setBusy] = React.useState(null);
  const [error, setError] = React.useState("");
  const issues = syncGraphIssues(edges, databases);

  const saveEdges = async (nextEdges) => {
    setError("");
    if (!onSaveSettings) throw new Error("Settings are not available");
    await onSaveSettings({ ...(settings || {}), syncEdges: nextEdges });
    setEditing(null);
  };
  const removeEdge = async (edge) => {
    try {
      await saveEdges(edges.filter((item) => item.id !== edge.id));
    } catch (e) {
      setError(String(e));
    }
  };
  const run = async (edgeIds) => {
    if (!onSyncEdges || !edgeIds.length) return;
    const key = edgeIds.length === 1 ? edgeIds[0] : "__all__";
    setBusy(key);
    setError("");
    try {
      const results = await onSyncEdges(edgeIds);
      setReports((current) => {
        const next = { ...current };
        for (const report of results || []) next[report.edgeId] = report;
        return next;
      });
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="sync-links-scroll">
      <div className="sync-links">
        <div className="sync-links-head">
          <div>
            <h3>Sync links</h3>
            <p>Sync chosen folders between databases automatically when both are open, or run one now.</p>
          </div>
          <div className="sync-links-actions">
            <button
              type="button" className="btn-ghost"
              disabled={!edges.length || !onSyncEdges || busy !== null}
              onClick={() => run(edges.filter((edge) => edge.enabled !== false).map((edge) => edge.id))}
            >
              {busy === "__all__" ? "Syncing…" : "Sync all now"}
            </button>
            <button
              type="button" className="btn-primary"
              onClick={() => setEditing({ edge: null })}
            >
              <Icon name="plus" size={15} /> New sync link
            </button>
          </div>
        </div>

        {issues.length > 0 && (
          <div role="alert" className="sync-warning">
            {issues.map((issue) => <p key={issue}>{issue}</p>)}
          </div>
        )}
        {error && <div role="alert" className="att-err">{error}</div>}
        {!edges.length && (
          <div className="revision-empty">
            No sync links yet. Create one to sync a folder between two databases; without any links nothing changes.
          </div>
        )}

        {edges.map((edge) => {
          const report = reports[edge.id];
          const first = databaseName(databases, edge.databaseA);
          const second = databaseName(databases, edge.databaseB);
          return (
            <section
              key={edge.id} className="sync-link-card"
              aria-label={`Sync link ${first} and ${second}`}
            >
              <div className="sync-link-head">
                <div className="sync-link-title">
                  <span>{first}</span>
                  <Icon name="link" size={14} />
                  <span>{second}</span>
                </div>
                <div className="sync-link-actions">
                  <button
                    type="button" className="btn-ghost"
                    disabled={!onSyncEdges || busy !== null}
                    onClick={() => run([edge.id])}
                  >
                    {busy === edge.id ? "Syncing…" : "Sync now"}
                  </button>
                  <button type="button" className="btn-ghost" onClick={() => setEditing({ edge })}>Edit</button>
                  <button
                    type="button" className="btn-ghost"
                    aria-label={`Delete sync link ${first} and ${second}`}
                    onClick={() => removeEdge(edge)}
                  >
                    Delete
                  </button>
                </div>
              </div>
              <div className="sync-link-meta">
                <span className={"home-db-state " + (edge.enabled === false ? "locked" : "unlocked")}>
                  {edge.enabled === false ? "Paused" : edge.autoSync === false ? "Manual" : "Automatic"}
                </span>
                <span>{edgePreview(edges, edge, (id) => databaseName(databases, id))}</span>
              </div>
              <ul className="sync-link-rules">
                {(edge.rules || []).map((rule) => (
                  <li key={rule.id} className="sync-rule-summary">
                    <span>{first} · {rule.groupA || "Root"}</span>
                    <strong>{directionLabel(rule.direction)}</strong>
                    <span>{second} · {rule.groupB || "Root"}</span>
                  </li>
                ))}
              </ul>
              {report && (
                <p className={report.error ? "sync-link-error" : "sync-link-status"} role={report.error ? "alert" : "status"}>
                  {reportSummary(report)}
                </p>
              )}
            </section>
          );
        })}
      </div>
      {editing && (
        <SyncEdgeModal
          edge={editing.edge}
          edges={edges}
          databases={databases}
          onSave={saveEdges}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  );
}
