import React from 'react';
import { Icon, TYPE_ICON } from './icons.jsx';
import { useTotp, formatTotpCode } from './totp.js';
// Trove — Home landing view and the Two-Factor Authentication codes list.

function Home({ databases, onOpenDatabase, onUnlockDatabase, onOpenTotp, onOpenDatabasePicker, onNewDatabase, onSettings }) {
  return (
    <div className="pane home" role="region" aria-label="Home">
      <div className="home-scroll">
        <div className="home-hero">
          <div className="home-badge"><Icon name="home" size={26} /></div>
          <div>
            <h2>Home</h2>
            <p>Your databases, one-time codes and the tools you need — in one place.</p>
          </div>
        </div>

        <div className="home-section-head">
          <div>
            <div className="home-sec-label">Databases</div>
            <div className="home-sec-sub">{databases.length ? `${databases.length} registered` : "Nothing registered yet"}</div>
          </div>
          <div className="home-head-actions">
            <button className="home-link" onClick={onOpenDatabasePicker}>Open database…</button>
            <button className="home-link" onClick={onNewDatabase}>New database…</button>
          </div>
        </div>

        {databases.length === 0 ? (
          <div className="home-empty">
            <div className="eglyph"><Icon name="db" size={26} /></div>
            <h3>No databases yet</h3>
            <p>Open an existing KeePass <span className="mono">.kdbx</span> file, or create a new one to get started.</p>
            <div className="home-empty-actions">
              <button className="btn-primary" onClick={onOpenDatabasePicker}><Icon name="file" size={15} /> Open database…</button>
              <button className="btn-secondary" onClick={onNewDatabase}><Icon name="plus" size={15} /> New database…</button>
            </div>
          </div>
        ) : (
          <div className="home-databases">
            {databases.map((db) => {
              const locked = !!db.locked;
              return (
                <div key={db.id} className={"home-db-card" + (locked ? " is-locked" : " is-unlocked")} data-database-id={db.id}>
                  <div className={"home-db-icon" + (db.readOnly ? " read-only" : "")}>
                    <Icon name={locked ? "lock" : "unlock"} size={19} />
                  </div>
                  <div className="home-db-meta">
                    <div className="home-db-name">{db.name}</div>
                    <div className="home-db-path" title={db.path || db.file}>{db.path || db.file}</div>
                  </div>
                  <span className={"home-db-state" + (db.readOnly ? " read-only" : locked ? " locked" : " unlocked")}>
                    {db.readOnly ? "Read only" : locked ? "Locked" : "Unlocked"}
                  </span>
                  <button
                    className={"home-db-action" + (locked ? "" : " is-open")}
                    onClick={() => (locked ? onUnlockDatabase(db) : onOpenDatabase(db))}
                    title={locked ? (db.readOnly ? "Read only — unlock to view" : "Unlock this database") : "Open this database"}
                  >
                    <Icon name={locked ? "unlock" : "folder"} size={14} /> {locked ? "Unlock" : "Open"}
                  </button>
                </div>
              );
            })}
          </div>
        )}

        <div className="home-sec-label home-quick-label">Quick actions</div>
        <div className="home-actions">
          <button className="home-card totp-card" onClick={onOpenTotp}>
            <span className="home-card-icon"><Icon name="shield" size={22} /></span>
            <span className="home-card-copy">
              <span className="home-card-title">Two-Factor Authentication</span>
              <span className="home-card-sub">View live one-time codes and countdowns from your unlocked databases.</span>
            </span>
            <Icon name="chevron" size={16} className="home-card-chev" />
          </button>
          <button className="home-card" onClick={onOpenDatabasePicker}>
            <span className="home-card-icon"><Icon name="file" size={20} /></span>
            <span className="home-card-copy">
              <span className="home-card-title">Open database</span>
              <span className="home-card-sub">Browse a .kdbx file or pick a registered database.</span>
            </span>
          </button>
          <button className="home-card" onClick={onNewDatabase}>
            <span className="home-card-icon"><Icon name="plus" size={20} /></span>
            <span className="home-card-copy">
              <span className="home-card-title">New database</span>
              <span className="home-card-sub">Create a fresh encrypted vault.</span>
            </span>
          </button>
          <button className="home-card" onClick={onSettings}>
            <span className="home-card-icon"><Icon name="gear" size={20} /></span>
            <span className="home-card-copy">
              <span className="home-card-title">Settings</span>
              <span className="home-card-sub">Appearance, app lock and SSH agent options.</span>
            </span>
          </button>
        </div>
      </div>
    </div>
  );
}

function TotpCodeRow({ databaseId, databaseName, entry, onOpen, onCopy, copiedKey }) {
  const { current, message } = useTotp(databaseId, entry.id);
  const code = current?.code ?? "";
  const formatted = formatTotpCode(code);
  const key = `${databaseId}:${entry.id}:totp`;
  const copied = copiedKey === key;
  const issuer = entry.issuer || entry.totpIssuer || entry.groupPath || "";
  return (
    <div
      className="totp-row"
      role="button"
      tabIndex={0}
      aria-label={`Open ${entry.title}`}
      onClick={() => onOpen(databaseId, entry)}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onOpen(databaseId, entry);
        }
      }}
    >
      <span className="totp-row-icon"><Icon name={TYPE_ICON[entry.type] || "shield"} size={17} /></span>
      <span className="totp-row-meta">
        <span className="totp-row-title">{entry.title}</span>
        <span className="totp-row-sub">
          {entry.username || "No account"}
          {issuer ? ` · ${issuer}` : ""}
        </span>
      </span>
      <span className="totp-row-code">
        <span className={"totp-code" + (current ? "" : " unavailable")}>{formatted || message}</span>
        {current && (
          <span className="totp-countdown" role="timer" aria-label="Time remaining">
            <span>{current.secondsLeft}s</span>
            <span className="totp-bar" aria-hidden="true"><i style={{ width: (100 * current.secondsLeft / current.period) + "%" }} /></span>
          </span>
        )}
      </span>
      <button
        type="button"
        className={"fact totp-copy" + (copied ? " copied" : "")}
        disabled={!current}
        aria-label="Copy one-time code"
        title="Copy one-time code"
        onClick={(e) => {
          e.stopPropagation();
          if (current) onCopy(current.code, key, "one-time code", true);
        }}
      >
        <Icon name={copied ? "check" : "copy"} size={16} />
      </button>
    </div>
  );
}

function TwoFactorList({ databases, onOpenEntry, onUnlockDatabase, onCopy, copiedKey, onOpenDatabase }) {
  const unlocked = databases.filter((db) => !db.locked);
  const locked = databases.filter((db) => db.locked);
  const groupsWithCodes = unlocked
    .map((db) => ({ db, entries: (db.entries || []).filter((entry) => entry.hasTotp) }))
    .filter((group) => group.entries.length > 0);
  const noCodes = groupsWithCodes.length === 0;
  const noDatabases = databases.length === 0;

  return (
    <div className="pane totp" role="region" aria-label="Two-Factor Authentication">
      <div className="totp-scroll">
        <div className="totp-head">
          <div className="home-badge"><Icon name="shield" size={24} /></div>
          <div>
            <h2>Two-Factor Authentication</h2>
            <p>Live one-time codes from your unlocked databases. Codes refresh automatically.</p>
          </div>
        </div>

        {noDatabases && (
          <div className="home-empty">
            <div className="eglyph"><Icon name="shield" size={26} /></div>
            <h3>No databases yet</h3>
            <p>Open a database with two-factor entries to see its codes here.</p>
            {onOpenDatabase && (
              <div className="home-empty-actions">
                <button className="btn-primary" onClick={onOpenDatabase}><Icon name="file" size={15} /> Open database…</button>
              </div>
            )}
          </div>
        )}

        {!noDatabases && noCodes && (
          <div className="totp-empty">
            <h3>No two-factor authentication codes</h3>
            <p>Add a 2FA secret to an entry from its detail pane and its live code will appear here.</p>
          </div>
        )}

        {groupsWithCodes.map(({ db, entries }) => (
          <section className="totp-group" key={db.id} aria-label={`${db.name} codes`}>
            <div className="totp-group-head">
              <span className="totp-group-name">{db.name}</span>
              <span className="totp-group-count">{entries.length} {entries.length === 1 ? "code" : "codes"}</span>
            </div>
            <div className="totp-rows">
              {entries.map((entry) => (
                <TotpCodeRow
                  key={`${db.id}:${entry.id}`}
                  databaseId={db.id}
                  databaseName={db.name}
                  entry={entry}
                  onOpen={onOpenEntry}
                  onCopy={onCopy}
                  copiedKey={copiedKey}
                />
              ))}
            </div>
          </section>
        ))}

        {locked.length > 0 && (
          <section className="totp-locked-list">
            <div className="home-sec-label">Locked databases</div>
            {locked.map((db) => (
              <div key={db.id} className="totp-locked-card" data-database-id={db.id}>
                <span className="home-db-icon"><Icon name="lock" size={18} /></span>
                <div className="home-db-meta">
                  <div className="home-db-name">{db.name}</div>
                  <div className="home-db-path" title={db.path || db.file}>{db.path || db.file}</div>
                </div>
                <span className="home-db-state locked">Locked</span>
                <button className="home-db-action" onClick={() => onUnlockDatabase(db)}>
                  <Icon name="unlock" size={14} /> Unlock
                </button>
              </div>
            ))}
            <p className="totp-locked-hint">Unlock a database to load its two-factor authentication codes.</p>
          </section>
        )}
      </div>
    </div>
  );
}

function MobileHeader({ onHome, onTotp, onOpenDatabase, onSettings, onSwitcher, hasDatabases }) {
  return (
    <header className="mobile-header">
      <div className="mobile-brand">
        <img src="/favicon.svg" alt="" width="20" height="20" />
        <span className="mobile-brand-name">Trove</span>
      </div>
      <div className="mobile-header-actions">
        <button type="button" className="mobile-header-btn" aria-label="Home" title="Home" onClick={onHome}>
          <Icon name="home" size={19} />
        </button>
        <button type="button" className="mobile-header-btn" aria-label="Two-Factor Authentication" title="Two-Factor Authentication" onClick={onTotp}>
          <Icon name="shield" size={19} />
        </button>
        {hasDatabases && (
          <button type="button" className="mobile-header-btn" aria-label="Databases" title="Switch database" onClick={onSwitcher}>
            <Icon name="unlock" size={19} />
          </button>
        )}
        <button type="button" className="mobile-header-btn" aria-label="Open database" title="Open database" onClick={onOpenDatabase}>
          <Icon name="file" size={19} />
        </button>
        <button type="button" className="mobile-header-btn" aria-label="Settings" title="Settings" onClick={onSettings}>
          <Icon name="gear" size={19} />
        </button>
      </div>
    </header>
  );
}

export { Home, TwoFactorList, MobileHeader };
