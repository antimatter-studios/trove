import React from 'react';
import { Icon, TYPE_ICON } from './icons.jsx';
import * as api from './api.js';
import { open as openDialog } from '@tauri-apps/plugin-dialog';
import { listen } from '@tauri-apps/api/event';
import { Switch } from './overlays.jsx';
import { splitRecycleBin } from './tree.js';
import { visibleRows } from './dnd.js';
// Trove — helpers + three-pane views

function relTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "—";
  const now = new Date();
  const s = Math.floor((now - d) / 1000);
  const day = 86400;
  if (s < 0) return "just now";
  if (s < 3600) return Math.max(1, Math.floor(s / 60)) + "m ago";
  if (s < day) return Math.floor(s / 3600) + "h ago";
  if (s < day * 30) return Math.floor(s / day) + "d ago";
  if (s < day * 365) return Math.floor(s / (day * 30)) + "mo ago";
  return Math.floor(s / (day * 365)) + "y ago";
}
function fullDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "—";
  return d.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" });
}
function strengthInfo(v) {
  if (v >= 85) return { label: "Excellent", color: "var(--green)" };
  if (v >= 70) return { label: "Strong", color: "var(--accent)" };
  if (v >= 45) return { label: "Fair", color: "var(--amber)" };
  return { label: "Weak", color: "var(--red)" };
}

/* ============ SIDEBAR ============ */
function TreeNode({ node, depth, open, setOpen, selected, onSelect, onEditTags, dnd, onDragStart }) {
  const hasKids = node.children && node.children.length > 0;
  const isOpen = open[node.path];
  const sel = selected === node.path;
  const bin = node.recycleBin;
  // Root and the bin stay put; every other folder can be carried. Only the
  // folder tree takes drops — the bin is emptied by deleting, not by filing.
  const draggable = !bin && node.groupPath.length > 0;
  const target = dnd && !node.inRecycleBin;
  const cls = dnd
    ? (dnd.source === node.path ? " dnd-source" : "")
      + (dnd.into === node.path ? (dnd.valid ? " dnd-into" : " dnd-into nodrop") : "")
      + (dnd.shifted.has(node.path) ? " dnd-shift" : "")
      + (dnd.gapRow === node.path ? " dnd-gap" : "")
      + (dnd.gapEnd === node.path ? " dnd-gap-end" : "")
    : "";
  return (
    <React.Fragment>
      <div
        className={"tree-row" + (sel ? " sel" : "") + (bin ? " bin" : "") + cls}
        data-path={node.path}
        data-drop-path={target ? node.path : undefined}
        data-open={isOpen ? "1" : undefined}
        title={bin ? "Deleted entries and folders wait here. Deleting from the bin is permanent." : undefined}
        style={{ paddingLeft: 6 + depth * 14, ...(dnd && dnd.gapIndent != null ? { "--gap-indent": dnd.gapIndent + "px" } : null) }}
        onPointerDown={draggable && onDragStart ? (e) => onDragStart(e, { kind: "group", path: node.path, label: node.name, icon: "folder" }) : undefined}
        // A click both lists the folder and opens/closes it, so the tree can
        // be walked without aiming for the chevron.
        onClick={() => { onSelect(node.path); if (hasKids) setOpen(node.path); }}
      >
        <span
          className={"tw" + (isOpen ? " open" : "")}
          onClick={(e) => { e.stopPropagation(); if (hasKids) setOpen(node.path); }}
          style={{ visibility: hasKids ? "visible" : "hidden" }}
        >
          <Icon name="chevron" size={13} />
        </span>
        <Icon name={bin ? "trash" : "folder"} size={15} className="tfic" />
        <span className="tr-name">{node.name}</span>
        {node.tags.length > 0 && <span className="tr-tag-count" title={`Tags: ${node.tags.join(", ")}`}>⌑{node.tags.length}</span>}
        {!bin && <button className="tr-edit-tags" title={`Edit ${node.name} folder`} aria-label={`Edit ${node.name} folder`} onClick={(e) => { e.stopPropagation(); onEditTags(node); }}><Icon name="edit" size={12} /></button>}
        <span className="tr-count" title={node.count !== node.own ? `${node.count} including subfolders, ${node.own} directly here` : undefined}>{node.count}</span>
      </div>
      {hasKids && isOpen && node.children.map((c) => (
        <TreeNode key={c.path} node={c} depth={depth + 1} open={open} setOpen={setOpen} selected={selected} onSelect={onSelect} onEditTags={onEditTags} dnd={dnd} onDragStart={onDragStart} />
      ))}
    </React.Fragment>
  );
}

/// How long a carried item has to rest on a closed folder before it opens.
const HOVER_OPEN_MS = 1000;

function Sidebar({ tree, selectedGroup, onSelectGroup, onEditGroupTags, database, onSwitcher, onEditMetadata, onSync, syncSelected, onNew, onDataLock, idleLabel, drag, onDragStart }) {
  const [open, setOpenState] = React.useState({ __root: true, inpace: true, personal: true, infra: false });
  const setOpen = (p) => setOpenState((o) => ({ ...o, [p]: !o[p] }));
  // The bin is not a folder you file things in; it is pinned apart below.
  const { tree: folders, bin } = React.useMemo(() => splitRecycleBin(tree), [tree]);

  // Resting on a closed folder opens it, so something can be carried deep
  // into the tree without letting go.
  const hoverPath = drag && drag.drop && drag.drop.hover;
  React.useEffect(() => {
    if (!hoverPath || open[hoverPath]) return undefined;
    const t = setTimeout(() => setOpenState((o) => ({ ...o, [hoverPath]: true })), HOVER_OPEN_MS);
    return () => clearTimeout(t);
  }, [hoverPath, open]);

  // What the tree looks like mid-drag: the folder being carried, the one it
  // would drop into, and the rows that slide down to open a gap where it would
  // land among its new siblings.
  const dnd = React.useMemo(() => {
    if (!drag) return null;
    const d = drag.drop || {};
    const out = {
      source: drag.item.kind === "group" ? drag.item.path : null,
      into: d.into || null, valid: !!d.valid,
      shifted: new Set(), gapRow: null, gapEnd: null, gapIndent: null,
    };
    if (!d.gapBefore) return out;
    const rows = visibleRows(folders, (p) => !!open[p]);
    const after = d.gapBefore.startsWith("__after:");
    const at = after ? rows.indexOf(d.gapBefore.slice(8)) + 1 : rows.indexOf(d.gapBefore);
    if (at <= 0) return out;
    const depth = d.parent ? d.parent.split("/").length + 1 : 1;
    out.gapIndent = 6 + depth * 14;
    if (at >= rows.length) {
      out.gapEnd = rows[rows.length - 1];
    } else {
      rows.slice(at).forEach((p) => out.shifted.add(p));
      out.gapRow = rows[at];
    }
    return out;
  }, [drag, folders, open]);
  return (
    <div className={"pane sidebar" + (dnd && !dnd.valid ? " dnd-no" : "")}>
      <div className="sb-scroll">
        {/* The database chip carries its own lock state: green unlocked, amber
            locked. State belongs on the thing it describes, not in a separate
            pill across the window — and with several databases registered, "which
            one is unlocked" is a per-database fact. */}
        <button
          className={"sb-database" + (database.locked ? " is-locked" : " is-unlocked")}
          onClick={onSwitcher}
          title={(database.locked ? "Locked" : "Unlocked") + " — click to switch database"}
        >
          <div className="vbadge">
            <Icon name={database.locked ? "lock" : "unlock"} size={16} />
          </div>
          <div style={{ minWidth: 0, flex: 1, textAlign: "left" }}>
            <div className="vname">{database.name}</div>
            <div className="vmeta">
              {database.locked ? "Locked" : "Unlocked"}
              {/* Countdown on its own line: mid-phrase wrapping read badly. */}
              {!database.locked && idleLabel ? <span className="vsub">{idleLabel}</span> : null}
            </div>
          </div>
          <Icon name="chevronDown" size={15} className="vchev" />
        </button>

        {onSync && <button className={'sb-sync' + (syncSelected ? ' selected' : '')} onClick={onSync} aria-pressed={!!syncSelected}><Icon name="link" size={16} />Database Sync</button>}
        <div className="sb-label">Groups</div>
        {folders.map((n) => (
          <TreeNode key={n.path} node={n} depth={0} open={open} setOpen={setOpen} selected={selectedGroup} onSelect={onSelectGroup} onEditTags={onEditGroupTags} dnd={dnd} onDragStart={onDragStart} />
        ))}
      </div>
      {bin && (
        <div className="sb-bin">
          <TreeNode node={bin} depth={0} open={open} setOpen={setOpen} selected={selectedGroup} onSelect={onSelectGroup} onEditTags={onEditGroupTags} dnd={dnd} onDragStart={onDragStart} />
        </div>
      )}
      {/* Pinned to the bottom of the sidebar: a new item goes into the database
          this pane belongs to, so the action lives with its target rather than
          floating in a global toolbar. */}
      {/* Both act on the database this pane represents: put its keys and files
          back, or add something to it. Neither is a global toolbar concern. */}
      <div className="sb-new">
        {!database.locked && (
          <button className="btn-lock" onClick={onDataLock}
                  title="Removes keys from the system agent and dematerializes files (⌘L)">
            <Icon name="lock" size={15} /> Data lock
          </button>
        )}
        <button className="btn-lock" onClick={onEditMetadata}>
          <Icon name="gear" size={15} /> Database metadata
        </button>
        <button className="btn-accent" onClick={onNew}>
          <Icon name="plus" size={16} />Create item
        </button>
      </div>
      <div className="sb-foot">
        <Icon name="lock" size={13} />
        <span>AES‑256 · Argon2id</span>
      </div>
    </div>
  );
}

/* ============ ENTRY LIST ============ */
function EntryList({ entries, selectedId, onSelect, title, subtitle, sort, onCycleSort, query, onQuery, searchRef, databaseName, drag, onDragStart }) {
  const listRef = React.useRef(null);
  React.useEffect(() => {
    const el = listRef.current && listRef.current.querySelector(".erow.sel");
    if (el) el.scrollIntoView ? null : null; // avoid scrollIntoView; rely on manual below
  }, [selectedId]);
  React.useEffect(() => {
    if (!listRef.current) return;
    const el = listRef.current.querySelector(".erow.sel");
    if (!el) return;
    const c = listRef.current, r = el.getBoundingClientRect(), cr = c.getBoundingClientRect();
    if (r.top < cr.top + 40) c.scrollTop -= (cr.top + 40 - r.top);
    else if (r.bottom > cr.bottom) c.scrollTop += (r.bottom - cr.bottom + 8);
  }, [selectedId]);

  const sortLabel = { title: "Title", modified: "Recently modified", strength: "Weakest first" }[sort];
  return (
    <div className={"pane list" + (drag && drag.drop && drag.drop.overList ? " dnd-no" : "")}>
      {/* Search sits above the list it filters — in the toolbar it was a global
          control that happened to change this pane. */}
      <div className="list-search" onClick={() => searchRef && searchRef.current && searchRef.current.focus()}>
        <Icon name="search" size={15} className="si" />
        <input
          ref={searchRef} value={query} spellCheck="false"
          onChange={(e) => onQuery(e.target.value)}
          placeholder={"Search " + (databaseName || "database").toLowerCase() + "…"}
        />
        {query ? (
          <button className="icon-btn" style={{ width: 22, height: 22 }} onClick={(e) => { e.stopPropagation(); onQuery(""); }}>
            <Icon name="x" size={13} />
          </button>
        ) : (
          <span className="kbd">/</span>
        )}
      </div>
      <div className="list-head">
        <div>
          <div className="lh-title">{title}</div>
          <div className="lh-sub">{subtitle}</div>
        </div>
        <button className="sort-chip" onClick={onCycleSort} title="Cycle sort">
          <Icon name="updown" size={13} />{sortLabel}
        </button>
      </div>
      <div className="col-head">
        <span>Entry</span><span style={{ textAlign: "right" }}>Modified</span>
      </div>
      <div className="list-scroll" ref={listRef}>
        {entries.length === 0 && (
          <div style={{ padding: "50px 20px", textAlign: "center", color: "var(--text-faint)", fontSize: 13 }}>No entries match.</div>
        )}
        {entries.map((e) => (
          <div
            key={e.id}
            className={"erow" + (e.id === selectedId ? " sel" : "") + (drag && drag.item.kind === "entry" && drag.item.id === e.id ? " dnd-source" : "")}
            onClick={() => onSelect(e.id)}
            onPointerDown={onDragStart ? (ev) => onDragStart(ev, { kind: "entry", id: e.id, label: e.title, icon: TYPE_ICON[e.type] || "key" }) : undefined}
          >
            <div className="cell-title">
              <span className="etype"><Icon name={TYPE_ICON[e.type] || "key"} size={16} /></span>
              <div className="etitle-wrap">
                <div className="etitle">
                  <span className="etitle-txt">{e.title}</span>
                  {e.fav && <Icon name="star" size={12} className="fav" />}
                  {e.strength < 45 && <span className="weakdot" title="Weak password" />}
                </div>
                <div className="egroup"><span>{e.username}</span><span className="eg-path">{"  ·  " + e.groupPath}</span></div>
              </div>
            </div>
            <div className="cell-mod">{relTime(e.modified)}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ============ DETAIL ============ */
function Field({ k, value, displayValue = value, secret, revealed, onReveal, link, onCopy, copiedKey, copyId, maskLen, copyTitle = "Copy", copyDisabled, children }) {
  const isCopied = copiedKey === copyId;
  const dots = typeof maskLen === "number" ? maskLen : (value ? value.length : 0);
  return (
    <div className="field">
      <span className="fk" title={k}>{k}</span>
      <span
        className={"fv" + (secret && !revealed ? " secret" : "") + (link ? " link" : "")}
        onClick={link ? () => onCopy(value, copyId, "url") : undefined}
        title={link ? value : undefined}
      >
        {secret && !revealed ? "•".repeat(Math.min(18, dots)) : displayValue}
      </span>
      {children}
      <div className="facts">
        {secret && (
          <button className="fact" onClick={onReveal} title={revealed ? "Hide" : "Reveal"}>
            <Icon name={revealed ? "eyeOff" : "eye"} size={16} />
          </button>
        )}
        {link && (
          <button className="fact" onClick={() => window.open(value, "_blank")} title="Open URL">
            <Icon name="external" size={16} />
          </button>
        )}
        <button className={"fact" + (isCopied ? " copied" : "")} disabled={copyDisabled} onClick={() => onCopy(value, copyId, secret ? "password" : k.toLowerCase())} title={copyTitle}>
          <Icon name={isCopied ? "check" : "copy"} size={16} />
        </button>
      </div>
    </div>
  );
}

function TotpField({ databaseId, entryId, onCopy, copiedKey }) {
  const [current, setCurrent] = React.useState(null);
  const [message, setMessage] = React.useState("Loading…");

  React.useEffect(() => {
    let active = true;
    let timer;

    async function refresh() {
      try {
        const result = await api.getTotp(databaseId, entryId);
        if (!active) return;
        if (!result) {
          setMessage("Code unavailable");
          return;
        }

        const { code, period, validForSecs } = result;
        const periodMs = period * 1000;
        // The backend reports whole seconds, and TOTP windows align to the Unix epoch.
        // Snap to the boundary so an IPC reply crossing it cannot extend an old code.
        const expiresAt = Math.floor((Date.now() + validForSecs * 1000) / periodMs) * periodMs;
        function tick() {
          const remaining = expiresAt - Date.now();
          if (remaining <= 0) {
            setCurrent(null);
            timer = setTimeout(refresh, 0);
            return;
          }
          setCurrent({ code, period, expiresAt, secondsLeft: Math.ceil(remaining / 1000) });
          timer = setTimeout(tick, remaining % 1000 || 1000);
        }
        tick();
      } catch {
        if (active) setMessage("Code unavailable");
      }
    }

    refresh();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [databaseId, entryId]);

  const code = current?.code ?? "";
  const midpoint = Math.floor(code.length / 2);
  const formatted = /^\d{6,}$/.test(code) ? code.slice(0, midpoint) + " " + code.slice(midpoint) : code;
  return (
    <Field
      k="One-time code" value={code} displayValue={formatted || message}
      copyId={entryId + ":totp"} copiedKey={copiedKey} copyTitle="Copy one-time code" copyDisabled={!current}
      onCopy={(value, key, kind) => {
        if (current && Date.now() < current.expiresAt) onCopy(value, key, kind, true);
      }}
    >
      {current && (
        <span className="totp-countdown" role="timer" aria-label="Time remaining">
          <span>{current.secondsLeft}s</span>
          <span className="totp-bar" aria-hidden="true"><i style={{ width: (100 * current.secondsLeft / current.period) + "%" }} /></span>
        </span>
      )}
    </Field>
  );
}

function AttributeField({ entry, field, fields, onCopy, copiedKey, onSave, onDelete }) {
  const [draft, setDraft] = React.useState(null);
  const [confirming, setConfirming] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const begin = (duplicate) => {
    let name = field.k;
    if (duplicate) {
      let suffix = 2;
      const names = new Set(fields.map((item) => item.k));
      while (names.has(`${field.k}(${suffix})`)) suffix += 1;
      name = `${field.k}(${suffix})`;
    }
    setDraft({ oldName: duplicate ? null : field.k, name, value: field.v });
    setConfirming(false);
    setError("");
  };
  const save = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await onSave(entry.id, draft.oldName, draft.name, draft.value);
      setDraft(null);
      setError("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await onDelete(entry.id, field.k);
      setConfirming(false);
      setError("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div>
      {draft ? (
        <div className="fld" style={{ marginBottom: 8 }}>
          <input className="inp mono" aria-label={`Attribute name ${field.k}`} value={draft.name} onChange={(e) => setDraft((d) => ({ ...d, name: e.target.value }))} />
          <textarea className="inp mono" aria-label={`Attribute value ${field.k}`} rows={2} value={draft.value} onChange={(e) => setDraft((d) => ({ ...d, value: e.target.value }))} />
          <div style={{ display: "flex", gap: 6 }}>
            <button className="btn-accent" onClick={save} disabled={busy || !draft.name.trim()}>Save</button>
            <button className="btn-ghost" onClick={() => setDraft(null)} disabled={busy}>Cancel</button>
          </div>
        </div>
      ) : (
        <>
          <Field k={field.k} value={field.v} onCopy={onCopy} copiedKey={copiedKey} copyId={entry.id + ":attr:" + field.k} />
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 4, marginTop: -5, marginBottom: 6 }}>
            <button className="icon-btn" title={`Edit ${field.k}`} aria-label={`Edit ${field.k}`} onClick={() => begin(false)}><Icon name="edit" size={14} /></button>
            <button className="icon-btn" title={`Duplicate ${field.k}`} aria-label={`Duplicate ${field.k}`} onClick={() => begin(true)}><Icon name="copy" size={14} /></button>
            {confirming ? (
              <>
                <button className="btn-danger" onClick={remove} disabled={busy}>Confirm delete</button>
                <button className="btn-ghost" onClick={() => setConfirming(false)} disabled={busy}>Cancel</button>
              </>
            ) : (
              <button className="icon-btn" title={`Delete ${field.k}`} aria-label={`Delete ${field.k}`} onClick={() => setConfirming(true)}><Icon name="trash" size={14} /></button>
            )}
          </div>
        </>
      )}
      {error && <div className="att-err">{error}</div>}
    </div>
  );
}

// Per-key agent policy. These write KeeAgent.settings, the same bytes
// KeePassXC reads, so a key configured here behaves identically in both tools.
// Expiry left blank means "use the app default" — which is what
// UseLifetimeConstraintWhenAdding=false means in the file.
function AgentSection({ entry, onChange }) {
  const on = !!entry.agentKey;
  const [lifetime, setLifetime] = React.useState(
    entry.agentLifetime == null ? "" : String(entry.agentLifetime)
  );
  // Re-sync when a different entry is selected, or the backend hands back new
  // values after a save.
  React.useEffect(() => {
    setLifetime(entry.agentLifetime == null ? "" : String(entry.agentLifetime));
  }, [entry.id, entry.agentLifetime]);

  const push = (patch) =>
    onChange(entry.id, patch.enabled ?? on, {
      lifetime: patch.lifetime !== undefined ? patch.lifetime : (lifetime === "" ? null : Number(lifetime)),
      confirm: patch.confirm ?? !!entry.agentConfirm,
      removeOnClose: patch.removeOnClose ?? entry.agentRemoveOnClose !== false,
    });

  return (
    <div className="dt-section">
      <div className="dt-sec-label">SSH agent</div>
      <div className="set-group">
        <div className="set-row">
          <div className="srb">
            <div className="srt">Add this key to the system agent</div>
            <div className="srd">
              Unlocking loads <code>{entry.sshKeyAttachment}</code> into your SSH agent,
              so every application can use it.
            </div>
          </div>
          <Switch checked={on} onChange={(v) => push({ enabled: v })} />
        </div>

        <div className={"set-row set-sub" + (on ? "" : " off")}>
          <div className="srb">
            <div className="srt">Expire after</div>
            <div className="srd">
              The agent drops this key once this long has passed. Leave blank to use
              the app default from Settings.
            </div>
          </div>
          <span className="set-num">
            <input className="inp" type="number" min="0" step="60" disabled={!on}
                   placeholder="default" value={lifetime}
                   onChange={(e) => setLifetime(e.target.value)}
                   onBlur={() => push({ lifetime: lifetime === "" ? null : Math.max(0, Number(lifetime) || 0) })} />
            <span className="unit">sec</span>
          </span>
        </div>

        <div className={"set-row set-sub" + (on ? "" : " off")}>
          <div className="srb">
            <div className="srt">Confirm before each use</div>
            <div className="srd">The agent asks before every signature. Needs an askpass helper.</div>
          </div>
          <Switch checked={!!entry.agentConfirm} disabled={!on}
                  onChange={(v) => push({ confirm: v })} />
        </div>

        <div className={"set-row set-sub" + (on ? "" : " off")}>
          <div className="srb">
            <div className="srt">Remove on data lock</div>
            <div className="srd">
              Off keeps this key in the agent even after a data lock, until it
              expires.
            </div>
          </div>
          <Switch checked={entry.agentRemoveOnClose !== false} disabled={!on}
                  onChange={(v) => push({ removeOnClose: v })} />
        </div>
      </div>
    </div>
  );
}

/// A value the item inherits: shown greyed, with where it comes from.
function Inherited({ attr }) {
  if (!attr || !attr.from) return null;
  return <span className="cap-inherit" title={"Inherited from " + attr.from}>{attr.value} · {attr.from}</span>;
}

/// `field:Password` / `attachment:cert.pem`, so one dropdown picks either.
function sourceOf(own) {
  if (own.field) return "field:" + own.field;
  if (own.attachment) return "attachment:" + own.attachment;
  return "";
}
function sourceAttrs(value) {
  const i = value.indexOf(":");
  if (i < 0) return {};
  return { [value.slice(0, i)]: value.slice(i + 1) };
}

/// One capability's items as editable rows. Every change writes the item at
/// once and redraws from what the backend returns, so the panel never shows a
/// state the database does not hold.
function CapabilityRows({ cap, columns, onSave, onRemove }) {
  return (
    <div className="cap-rows">
      {cap.items.map((item) => (
        <div className="cap-row" key={item.key}>
          <span className="cap-key">{item.key}</span>
          {columns.map((c) => (
            <span className="cap-cell" key={c.name}>{c.render(item, (patch) => onSave({ ...item.own, ...patch }))}</span>
          ))}
          <button className="icon-btn" title="Remove" onClick={() => onRemove(item.key)}>
            <Icon name="trash" size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}

/// What `trove exec` exports from this entry: its EnvAgent.settings. No
/// document means exec exports nothing, so the section only exists once the
/// capability is added.
function EnvSection({ cap, onSave, onRemove, onOff }) {
  const [name, setName] = React.useState("");
  const [source, setSource] = React.useState("");
  const sources = [
    ...cap.fields.map((f) => ["field:" + f, f]),
    ...cap.attachments.map((a) => ["attachment:" + a, a + " (file path)"]),
  ];
  const add = () => {
    const n = name.trim();
    if (!n || !source) return;
    onSave({ name: n, ...sourceAttrs(source) });
    setName(""); setSource("");
  };
  const columns = [
    {
      name: "source",
      render: (item, save) => (
        <select className="inp" value={sourceOf(item.own)}
                onChange={(e) => { const { field, attachment, ...rest } = item.own; save({ ...rest, field: undefined, attachment: undefined, ...sourceAttrs(e.target.value) }); }}>
          {sources.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
        </select>
      ),
    },
    {
      name: "export",
      render: (item, save) => (
        <select className="inp" value={item.own.export || ""} title="Also export into the shell at unlock"
                onChange={(e) => save({ export: e.target.value })}>
          <option value="">{item.effective.export ? "inherit (" + item.effective.export.value + ")" : "exec only"}</option>
          <option value="none">exec only</option>
          <option value="shell">exec + shell</option>
        </select>
      ),
    },
    {
      name: "confirm",
      render: (item, save) => (
        <label className="cap-check" title="Require Touch ID for each use">
          <input type="checkbox" checked={item.effective.confirm?.value === "true"}
                 disabled={item.effective.confirm?.value === "true" && !!item.effective.confirm?.from}
                 onChange={(e) => save({ confirm: e.target.checked ? "true" : "" })} />
          <span>Touch ID</span>
          <Inherited attr={item.effective.confirm} />
        </label>
      ),
    },
  ];
  return (
    <div className="dt-section">
      <div className="dt-sec-label cap-head">
        <span>Environment · {cap.items.length}{cap.legacy ? " · from Exec.* fields" : ""}</span>
        <button className="att-blank" onClick={onOff} title="Delete EnvAgent.settings: trove exec exports nothing from this entry">turn off</button>
      </div>
      <CapabilityRows cap={cap} columns={columns} onSave={onSave} onRemove={onRemove} />
      <div className="cap-add">
        <input className="inp mono" placeholder="VARIABLE_NAME" value={name} spellCheck="false"
               onChange={(e) => setName(e.target.value.toUpperCase())}
               onKeyDown={(e) => { if (e.key === "Enter") add(); }} />
        <select className="inp" value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="">choose a source…</option>
          {sources.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
        </select>
        <button className="btn-accent" onClick={add} disabled={!name.trim() || !source}>Add</button>
      </div>
    </div>
  );
}

/// The GPG keys the agent serves from this entry: its GpgAgent.settings.
function GpgSection({ cap, onSave, onRemove, onOff }) {
  const [key, setKey] = React.useState("");
  const columns = [
    {
      name: "uses",
      render: (item, save) => (
        <select className="inp" value={item.own.uses || ""} onChange={(e) => save({ uses: e.target.value })}>
          <option value="">{item.effective.uses ? "inherit (" + item.effective.uses.value + ")" : "sign and decrypt"}</option>
          <option value="sign">sign</option>
          <option value="decrypt">decrypt</option>
          <option value="both">sign and decrypt</option>
        </select>
      ),
    },
    {
      name: "confirm",
      render: (item, save) => (
        <label className="cap-check" title="Require Touch ID for each use">
          <input type="checkbox" checked={item.effective.confirm?.value === "true"}
                 onChange={(e) => save({ confirm: e.target.checked ? "true" : "" })} />
          <span>Touch ID</span>
          <Inherited attr={item.effective.confirm} />
        </label>
      ),
    },
  ];
  const unused = cap.attachments.filter((a) => !cap.items.some((i) => i.key === a));
  return (
    <div className="dt-section">
      <div className="dt-sec-label cap-head">
        <span>GPG agent · {cap.items.length}{cap.legacy ? " · from gpg-priv" : ""}</span>
        <button className="att-blank" onClick={onOff} title="Serve none of this entry's GPG keys">turn off</button>
      </div>
      <CapabilityRows cap={cap} columns={columns} onSave={onSave} onRemove={onRemove} />
      {unused.length > 0 && (
        <div className="cap-add">
          <select className="inp" value={key} onChange={(e) => setKey(e.target.value)}>
            <option value="">serve another attachment…</option>
            {unused.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
          <button className="btn-accent" disabled={!key} onClick={() => { onSave({ attachment: key }); setKey(""); }}>Add</button>
        </div>
      )}
    </div>
  );
}

/// The settings sections an entry has, and "+ Add capability" for the rest.
/// Materialize lives with the attachments it writes; SSH with its key.
function CapabilitySections({ databaseId, entry }) {
  const [caps, setCaps] = React.useState([]);
  const [err, setErr] = React.useState("");
  React.useEffect(() => {
    let live = true;
    setErr("");
    (async () => {
      try { const c = await api.entryCapabilities(databaseId, entry.id); if (live) setCaps(c || []); }
      catch (e) { if (live) setErr(String(e)); }
    })();
    return () => { live = false; };
  }, [databaseId, entry.id]);
  const run = async (call) => {
    try { setCaps((await call()) || []); setErr(""); }
    catch (e) { setErr(String(e)); }
  };
  const handlers = (name) => ({
    onSave: (attrs) => run(() => api.setCapabilityItem(databaseId, entry.id, name, Object.fromEntries(Object.entries(attrs).filter(([, v]) => v !== undefined)))),
    onRemove: (key) => run(() => api.removeCapabilityItem(databaseId, entry.id, name, key)),
    onOff: () => run(() => api.setCapabilityOn(databaseId, entry.id, name, false)),
  });
  const env = caps.find((c) => c.capability === "env-agent");
  const gpg = caps.find((c) => c.capability === "gpg-agent");
  const addable = [
    env && !env.on && ["env-agent", "Export variables to trove exec"],
    gpg && !gpg.on && gpg.attachments.length > 0 && ["gpg-agent", "Serve a GPG key"],
  ].filter(Boolean);
  return (
    <>
      {env?.on && <EnvSection cap={env} {...handlers("env-agent")} />}
      {gpg?.on && <GpgSection cap={gpg} {...handlers("gpg-agent")} />}
      {(addable.length > 0 || err) && (
        <div className="dt-section cap-addcap">
          {addable.map(([name, label]) => (
            <button key={name} className="att-add" onClick={() => run(() => api.setCapabilityOn(databaseId, entry.id, name, true))}>
              <Icon name="plus" size={13} /> {label}
            </button>
          ))}
          {err && <div className="att-err">{err}</div>}
        </div>
      )}
    </>
  );
}

function fmtBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + " KB";
  return (n / (1024 * 1024)).toFixed(1) + " MB";
}

/// A bar for a database write, which takes seconds and cannot be made not to.
///
/// KDBX rotates the master seed on every save, so every save re-runs Argon2 at
/// whatever cost the database is configured for. `estimateMs` is what the LAST
/// write on this database actually took, measured by the backend — so the bar
/// tracks the real thing rather than an invented duration. It stops at 95% and
/// waits there: the remainder is the file landing, and a bar that hits 100%
/// before the work is done is worse than one that pauses.
function WriteBar({ estimateMs, label }) {
  const [pct, setPct] = React.useState(0);
  React.useEffect(() => {
    if (!estimateMs) return undefined;          // nothing measured yet
    const started = Date.now();
    const t = setInterval(() => {
      setPct(Math.min(95, ((Date.now() - started) / estimateMs) * 100));
    }, 40);
    return () => clearInterval(t);
  }, [estimateMs]);

  return (
    <div className="write-bar" role="progressbar" aria-label={label}>
      <div className="write-bar-label">{label}</div>
      <div className="write-track">
        {estimateMs ? (
          <div className="write-fill" style={{ width: pct + "%" }} />
        ) : (
          // No measurement to go on — say "working" honestly instead of
          // drawing a percentage out of thin air.
          <div className="write-fill indet" />
        )}
      </div>
    </div>
  );
}

/// The files an entry carries, and where each one lands on disk.
///
/// One entry holds several — an SSH key and its `.pub`, a certificate and the
/// key that matches it — so this is a list you pick from rather than a single
/// slot. Selecting one opens its content and its materialize settings together,
/// because "what is this file" and "where does it go" are the same question.
function AttachmentsSection({ databaseId, entry }) {
  const [items, setItems] = React.useState([]);
  const [sel, setSel] = React.useState(null);
  const [text, setText] = React.useState("");
  const [dirty, setDirty] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [adding, setAdding] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  // Materialize fields are edited locally and applied on Save, so a half-typed
  // path is never written to the database.
  const [mat, setMat] = React.useState({ target: "", mode: "", ttl: "", allowDiskBacked: false, useDir: false });
  // A picked file shows in the list the moment it is picked. The write behind
  // it is seconds of Argon2, and a list that stays empty until it lands reads
  // as "nothing happened" — which is what it looked like.
  const [pending, setPending] = React.useState(null);
  // The selection as a picture, when it is one, and whether the reader asked
  // to see an SVG's source instead.
  const [img, setImg] = React.useState(null);
  const [asText, setAsText] = React.useState(false);
  // `{ estimateMs }` while a database write is in flight, `null` otherwise.
  const [write, setWrite] = React.useState(null);

  // The backend emits this around every save, in any part of the app. Only
  // listen while mounted — a stale listener would drive a bar nobody can see.
  React.useEffect(() => {
    let stop;
    listen("database-write", (e) => {
      const { phase, estimateMs } = e.payload || {};
      setWrite(phase === "start" ? { estimateMs: estimateMs || 0 } : null);
    }).then((f) => { stop = f; });
    return () => { if (stop) stop(); };
  }, []);

  const load = React.useCallback(async () => {
    try {
      const list = await api.listAttachments(databaseId, entry.id);
      setItems(list);
      return list;
    } catch (e) { setErr(String(e)); return []; }
  }, [databaseId, entry.id]);

  // Reload whenever the entry changes, and drop any selection from the last one.
  React.useEffect(() => {
    setSel(null); setText(""); setDirty(false); setErr(""); setAdding(false);
    setImg(null); setAsText(false); setPending(null);
    load();
  }, [load]);

  const open = async (a) => {
    setSel(a.name); setErr(""); setDirty(false); setAdding(false);
    // A target that comes from a group's directory is not the item's own: show
    // it as inherited and keep the box empty, so saving keeps inheriting.
    const inherited = !!a.targetFrom;
    setMat({ target: inherited ? "" : a.target, mode: a.mode, ttl: a.ttl, allowDiskBacked: a.allowDiskBacked, useDir: inherited });
    setImg(null); setAsText(false);
    if (a.isImage) {
      try { setImg(await api.readAttachmentImage(databaseId, entry.id, a.name)); }
      catch (e) { setErr(String(e)); }
    }
    if (!a.isText) { setText(""); return; }
    try { setText(await api.readAttachment(databaseId, entry.id, a.name)); }
    catch (e) { setText(""); setErr(String(e)); }
  };

  const current = items.find((a) => a.name === sel);

  const saveContent = async () => {
    if (!sel || busy) return;
    setBusy(true); setErr("");
    try { setItems(await api.saveAttachment(databaseId, entry.id, sel, text)); setDirty(false); }
    catch (e) { setErr(String(e)); }
    setBusy(false);
  };

  const saveMaterialize = async () => {
    if (!sel || busy) return;
    setBusy(true); setErr("");
    try { setItems(await api.setAttachmentMaterialize(databaseId, entry.id, sel, mat)); }
    catch (e) { setErr(String(e)); }
    setBusy(false);
  };

  const remove = async (name) => {
    if (busy) return;
    setBusy(true); setErr("");
    try {
      setItems(await api.deleteAttachment(databaseId, entry.id, name));
      if (sel === name) { setSel(null); setText(""); }
    } catch (e) { setErr(String(e)); }
    setBusy(false);
  };

  // Pick a real file off disk. Its bytes are attached verbatim, so a binary —
  // a .p12, a DER certificate — survives intact.
  const pickFile = async () => {
    if (busy) return;
    let picked;
    try { picked = await openDialog({ multiple: false, directory: false }); }
    catch (e) { setErr(String(e)); return; }
    if (!picked) return;
    const base = String(picked).split("/").pop();
    setPending(base);
    setBusy(true); setErr(""); setAdding(false);
    try {
      const list = await api.attachFile(databaseId, entry.id, picked);
      setItems(list);
      const made = list.find((a) => a.name === base);
      if (made) await open(made);
    } catch (e) { setErr(String(e)); }
    setPending(null);
    setBusy(false);
  };

  const add = async () => {
    const name = newName.trim();
    if (!name || busy) return;
    setBusy(true); setErr(""); setPending(name);
    try {
      const list = await api.saveAttachment(databaseId, entry.id, name, "");
      setItems(list); setAdding(false); setNewName("");
      const made = list.find((a) => a.name === name);
      if (made) await open(made);
    } catch (e) { setErr(String(e)); }
    setPending(null);
    setBusy(false);
  };

  return (
    <div className="dt-section">
      <div className="dt-sec-label" style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
        <span>Attachments{items.length ? ` · ${items.length}` : ""}</span>
        <span className="att-addgroup">
          <button className="att-add" onClick={pickFile} disabled={busy}>
            <Icon name="plus" size={13} /> Add file…
          </button>
          {/* NOT a second Add button. One takes a file that already exists,
              the other makes an empty one to type into — as two matching
              buttons ("Add file…" / "New") they read as the same action
              twice. A quiet link says which is the ordinary one. */}
          <button
            className="att-blank" disabled={busy}
            title="Create an empty file and type its contents here"
            onClick={() => { setAdding((a) => !a); setNewName(""); }}
          >
            or start a blank one
          </button>
        </span>
      </div>

      {write && <WriteBar estimateMs={write.estimateMs} label="Encrypting the database…" />}

      {adding && (
        <div className="att-new">
          <input
            autoFocus value={newName} spellCheck="false"
            placeholder="file name, e.g. id_ed25519.pub"
            onChange={(e) => setNewName(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") add(); if (e.key === "Escape") setAdding(false); }}
          />
          <button className="btn-accent" onClick={add} disabled={!newName.trim()}>Create</button>
        </div>
      )}

      {items.length === 0 && !adding && (
        <div className="att-empty">No files on this entry.</div>
      )}

      <div className="att-list">
        {items.map((a) => (
          <div
            key={a.name}
            className={"att-row" + (a.name === sel ? " sel" : "")}
            onClick={() => (a.name === sel ? setSel(null) : open(a))}
          >
            <Icon name={a.isText ? "file" : "lock"} size={15} />
            <span className="att-name">{a.name}</span>
            {a.target && <span className="att-badge" title={a.target}>→ {a.target}</span>}
            <span className="att-kind">{a.kind}</span>
            <span className="att-size">{fmtBytes(a.size)}</span>
            <button
              className="icon-btn" title="Remove this file"
              onClick={(e) => { e.stopPropagation(); remove(a.name); }}
            >
              <Icon name="trash" size={14} />
            </button>
          </div>
        ))}
        {pending && !items.some((a) => a.name === pending) && (
          <div className="att-row pending">
            <Icon name="file" size={15} />
            <span className="att-name">{pending}</span>
            <span className="att-kind">saving…</span>
          </div>
        )}
      </div>

      {err && <div className="att-err">{err}</div>}

      {current && (
        <div className="att-editor">
          {current.isImage && !asText ? (
            <>
              <div className="att-sub">
                <span>{current.kind} · {fmtBytes(current.size)}</span>
                {/* SVG is both — a picture and something a person may want to
                    read. Offer the source rather than choosing for them. */}
                {current.isText && (
                  <button className="att-blank" onClick={() => setAsText(true)}>show the source</button>
                )}
              </div>
              {img ? (
                <div className="att-preview">
                  <img alt={current.name} src={`data:${img.mime};base64,${img.base64}`} />
                </div>
              ) : (
                <div className="att-binary">Reading the picture…</div>
              )}
            </>
          ) : current.isText ? (
            <>
              <div className="att-sub">
                <span>Content</span>
                {current.isImage && (
                  <button className="att-blank" onClick={() => setAsText(false)}>show the picture</button>
                )}
              </div>
              <textarea
                value={text} spellCheck="false"
                onChange={(e) => { setText(e.target.value); setDirty(true); }}
              />
              <div className="att-actions">
                <button className="btn-accent" onClick={saveContent} disabled={!dirty || busy}>
                  {dirty ? "Save changes" : "Saved"}
                </button>
              </div>
            </>
          ) : (
            <div className="att-binary">
              <Icon name="lock" size={14} /> {current.kind} · {fmtBytes(current.size)} — not shown
              as text, because saving a re-encoded copy over it would corrupt it.
            </div>
          )}

          <div className="att-sub">Materializes to</div>
          <div className="att-mat">
            <label>
              <span>Path</span>
              <input
                value={mat.target} spellCheck="false"
                placeholder={current.targetFrom ? current.target + " (" + current.targetFrom + ")" : "leave empty to write nothing on unlock"}
                onChange={(e) => setMat((m) => ({ ...m, target: e.target.value }))}
              />
            </label>
            <label className="att-check">
              <input
                type="checkbox" checked={mat.useDir} disabled={!!mat.target.trim()}
                onChange={(e) => setMat((m) => ({ ...m, useDir: e.target.checked }))}
              />
              <span>With no path, write it into the folder's directory</span>
            </label>
            <label>
              <span>Mode</span>
              <input
                value={mat.mode} placeholder="0600" spellCheck="false"
                onChange={(e) => setMat((m) => ({ ...m, mode: e.target.value }))}
              />
            </label>
            <label>
              <span>TTL</span>
              <input
                value={mat.ttl} placeholder="seconds, optional" spellCheck="false"
                onChange={(e) => setMat((m) => ({ ...m, ttl: e.target.value }))}
              />
            </label>
            <label className="att-check">
              <input
                type="checkbox" checked={mat.allowDiskBacked}
                onChange={(e) => setMat((m) => ({ ...m, allowDiskBacked: e.target.checked }))}
              />
              <span>Allow a target that is not memory-backed</span>
            </label>
          </div>
          <div className="att-actions">
            <button className="btn-accent" onClick={saveMaterialize} disabled={busy}>
              Apply
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function Detail({ databaseId, entry, notes, fields, password, onCopy, copiedKey, onEdit, onDelete, onToggleFav, revealed, onToggleReveal, onToggleAgentKey, onSaveAttribute, onDeleteAttribute, onHistory, onAddTotp, appActions }) {
  if (!entry) {
    return (
      <div className="pane detail">
        <div className="detail-bar">{appActions}</div>
        <div className="empty">
          <div className="eglyph"><Icon name="key" size={30} /></div>
          <h3>No entry selected</h3>
          <p>Pick an entry from the list, or press <span className="kbd">⌘K</span> to search your whole database.</p>
        </div>
      </div>
    );
  }
  const si = strengthInfo(entry.strength);
  return (
    <div className="pane detail">
      {/* App-level controls live at the top of this column now; there is no
          global toolbar row above the three panes. */}
      <div className="detail-bar">{appActions}</div>
      <div className="detail-scroll">
        <div className="dt-hero">
          <div className="dt-crumb">
            {entry.group.map((g, i) => (
              <React.Fragment key={i}>
                <span className="seg">{g}</span><span className="sl"><Icon name="chevron" size={11} /></span>
              </React.Fragment>
            ))}
            <span style={{ color: "var(--text-dim)" }}>{entry.title}</span>
          </div>
          <div className="dt-titlerow">
            <div className="dt-badge"><Icon name={TYPE_ICON[entry.type] || "key"} size={24} /></div>
            <div style={{ minWidth: 0 }}>
              <div className="dt-title">{entry.title}</div>
              <div className="dt-type"><Icon name="hash" size={12} />{entry.type}</div>
            </div>
            <div className="dt-actions">
              {onHistory && <button className="icon-btn" onClick={() => onHistory(entry)} title="Entry history" aria-label="Entry history"><Icon name="clock" size={17} /></button>}
              <button className={"icon-btn" + (entry.fav ? " active" : "")} onClick={() => onToggleFav(entry.id)} title="Favorite"><Icon name="star" size={17} /></button>
              <button className="icon-btn" onClick={() => onEdit(entry)} title="Edit (E)"><Icon name="edit" size={17} /></button>
              <button className="icon-btn" onClick={() => onDelete(entry)} title="Delete"><Icon name="trash" size={17} /></button>
            </div>
          </div>
        </div>

        {((entry.tags || []).some((tag) => tag.toLowerCase() !== "favorite") || (entry.inheritedTags || []).length > 0) && (
          <div className="dt-section">
            <div className="dt-sec-label">Tags</div>
            <div className="tag-list">
              {(entry.tags || []).filter((tag) => tag.toLowerCase() !== "favorite").map((tag) => <span className="tag-chip" key={`direct-${tag}`}>{tag}</span>)}
              {(entry.inheritedTags || []).map((tag) => <span className="tag-chip inherited" key={`inherited-${tag}`} title="Inherited from a group">{tag}</span>)}
            </div>
          </div>
        )}

        <div className="dt-section">
          <div className="dt-sec-label cap-head">
            <span>Credentials</span>
            {onAddTotp && !entry.hasTotp && (
              <button className="att-add" onClick={() => onAddTotp(entry)}>
                <Icon name="plus" size={13} /> Add 2FA
              </button>
            )}
          </div>
          <Field k="Username" value={entry.username} onCopy={onCopy} copiedKey={copiedKey} copyId={entry.id + ":user"} />
          <Field k="Password" value={password || ""} maskLen={entry.pwLen} secret revealed={revealed} onReveal={onToggleReveal} onCopy={onCopy} copiedKey={copiedKey} copyId={entry.id + ":pass"} />
          <div className="strength">
            <div className="strength-bar"><i style={{ width: entry.strength + "%", background: si.color }} /></div>
            <div className="strength-meta">
              <span style={{ color: si.color, fontWeight: 600, fontSize: 11.5 }}>{si.label}</span>
              <span style={{ color: "var(--text-faint)", fontFamily: "var(--font-mono)", fontSize: 11 }}>{entry.strength}/100 · {entry.pwLen} chars</span>
            </div>
          </div>
          {entry.hasTotp && (
            <TotpField key={JSON.stringify([databaseId, entry.id, entry.modified])} databaseId={databaseId} entryId={entry.id} onCopy={onCopy} copiedKey={copiedKey} />
          )}
          {entry.url && <div style={{ height: 8 }} />}
          {entry.url && <Field k="URL" value={entry.url} link onCopy={onCopy} copiedKey={copiedKey} copyId={entry.id + ":url"} />}
        </div>

        {entry.sshKeyAttachment && (
          <AgentSection entry={entry} onChange={onToggleAgentKey} />
        )}

        <AttachmentsSection databaseId={databaseId} entry={entry} />

        <CapabilitySections databaseId={databaseId} entry={entry} />

        {fields && fields.length > 0 && (
          <div className="dt-section">
            <div className="dt-sec-label">Attributes</div>
            {fields.map((f) => (
              <AttributeField key={f.k} entry={entry} field={f} fields={fields} onCopy={onCopy} copiedKey={copiedKey} onSave={onSaveAttribute} onDelete={onDeleteAttribute} />
            ))}
          </div>
        )}

        {notes && (
          <div className="dt-section">
            <div className="dt-sec-label">Notes</div>
            <div className="notes">{notes}</div>
          </div>
        )}

        <div className="dt-section" style={{ borderBottom: "none" }}>
          <div className="dt-sec-label">Metadata</div>
          <div className="meta-grid">
            <div className="meta-item"><div className="ml">Modified</div><div className="mv">{fullDate(entry.modified)} · {relTime(entry.modified)}</div></div>
            <div className="meta-item"><div className="ml">Created</div><div className="mv">{fullDate(entry.created)}</div></div>
            <div className="meta-item"><div className="ml">Group</div><div className="mv">{entry.groupPath}</div></div>
            <div className="meta-item"><div className="ml">UUID</div><div className="mv">{"trv-" + entry.id.padStart(4, "0") + "-a91f"}</div></div>
          </div>
        </div>
      </div>
    </div>
  );
}

export { relTime, fullDate, strengthInfo, Sidebar, EntryList, Detail, CapabilitySections };
