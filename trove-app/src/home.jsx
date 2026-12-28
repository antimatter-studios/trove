import React from 'react';
import { Icon, TYPE_ICON } from './icons.jsx';
import { useTotp, formatTotpCode } from './totp.js';
import { databaseLocation } from './databaseLabel.js';
// Trove — Home landing view and the Two-Factor Authentication codes list.

// How many live codes Home previews before "View all".
const HOME_TOTP_PREVIEW = 3;

// Entries with a one-time code, in the order the 2FA screen lists them.
function totpEntries(databases) {
  return databases
    .filter((db) => !db.locked)
    .flatMap((db) => (db.entries || []).filter((entry) => entry.hasTotp).map((entry) => ({ db, entry })));
}

function Home({ databases, onOpenDatabase, onUnlockDatabase, onOpenTotp, onOpenEntry, onCopy, copiedKey, onOpenDatabasePicker, onNewDatabase }) {
  const codes = totpEntries(databases);
  const preview = codes.slice(0, HOME_TOTP_PREVIEW);
  const totpEmpty = databases.length === 0
    ? "Open a database to see its one-time codes here."
    : databases.every((db) => db.locked)
      ? "Unlock a database to see its one-time codes."
      : "No one-time codes yet. Add 2FA to an entry and its code appears here.";
  return (
    <div className="pane home" role="region" aria-label="Home">
      <div className="home-scroll">
        <section className="home-totp" aria-label="Two-Factor Authentication">
          <div className="home-section-head">
            <div>
              <div className="home-sec-label">Two-Factor Authentication</div>
              {codes.length > 0 && (
                <div className="home-sec-sub">{codes.length} {codes.length === 1 ? "code" : "codes"}</div>
              )}
            </div>
          </div>
          {preview.length > 0 ? (
            <div className="totp-rows">
              {preview.map(({ db, entry }) => (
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
          ) : (
            <p className="home-totp-empty">{totpEmpty}</p>
          )}
          <button type="button" className="btn-ghost home-view-all" onClick={onOpenTotp}>
            View all <Icon name="chevron" size={14} />
          </button>
        </section>

        <section className="home-dbs" aria-label="Databases">
          <div className="home-section-head">
            <div>
              <div className="home-sec-label">Databases</div>
              {databases.length > 0 && (
                <div className="home-sec-sub">{databases.length} registered</div>
              )}
            </div>
          </div>

          {databases.length === 0 ? (
            <div className="home-empty">
              <div className="eglyph"><Icon name="db" size={26} /></div>
              <h3>No databases yet</h3>
              <p>Open an existing KeePass <span className="mono">.kdbx</span> file, or create a new one.</p>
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
                      <div className="home-db-path" title={databaseLocation(db)}>{databaseLocation(db)}</div>
                    </div>
                    <span className={"home-db-state" + (db.readOnly ? " read-only" : locked ? " locked" : " unlocked")}>
                      {db.readOnly ? "Read only" : locked ? "Locked" : "Unlocked"}
                    </span>
                    <button
                      className={"btn-" + (locked ? "accent" : "ghost") + " home-db-action"}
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

          <div className="home-bottom-actions">
            <button className="btn-ghost home-new" onClick={onNewDatabase}>
              <Icon name="plus" size={15} /> New database
            </button>
            <button className="btn-primary home-open" onClick={onOpenDatabasePicker}>
              <Icon name="file" size={15} /> Open database
            </button>
          </div>
        </section>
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

function TwoFactorList({ databases, location, onAddCode, onChangeLocation, onOpenEntry, onUnlockDatabase, onCopy, copiedKey, onOpenDatabase, mobile }) {
  const unlocked = databases.filter((db) => !db.locked);
  const locked = databases.filter((db) => db.locked);
  const groupsWithCodes = unlocked
    .map((db) => ({ db, entries: (db.entries || []).filter((entry) => entry.hasTotp) }))
    .filter((group) => group.entries.length > 0);
  const noCodes = groupsWithCodes.length === 0;
  const noDatabases = databases.length === 0;
  const canAdd = databases.some((db) => !db.locked && !db.readOnly);
  const locationDb = location ? databases.find((db) => db.id === location.databaseId) : null;
  const locationText = !location
    ? "No writable database open"
    : `${locationDb ? locationDb.name : "Unavailable database"} · ${location.group || "2FA"}`
      + (locationDb && locationDb.locked ? " (locked)" : locationDb && locationDb.readOnly ? " (read only)" : "");

  return (
    <div className="pane totp" role="region" aria-label="Two-Factor Authentication">
      <div className="totp-scroll">
        <div className="totp-head-row">
          <div className={"totp-head" + (mobile ? " mobile-compact" : "")}>
            <div className="home-badge"><Icon name="shield" size={24} /></div>
            <div className="page-head-text">
              {!mobile && <h2>Two-Factor Authentication</h2>}
              <p>Live one-time codes from your unlocked databases. Codes refresh automatically.</p>
            </div>
          </div>
          {onAddCode && (
            <button
              type="button" className="btn-primary totp-add-btn"
              disabled={!canAdd}
              title={canAdd ? "Add a two-factor code" : "Unlock a writable database first"}
              onClick={onAddCode}
            >
              <Icon name="plus" size={15} /> Add code
            </button>
          )}
        </div>

        {!noDatabases && onAddCode && (
          <div className="totp-location" aria-label="Default 2FA location">
            <span className="totp-location-icon"><Icon name="folder" size={17} /></span>
            <div className="totp-location-meta">
              <span className="totp-location-label">Default location</span>
              <span className="totp-location-value">{locationText}</span>
            </div>
            {onChangeLocation && (
              <button
                type="button" className="btn-ghost totp-location-change"
                disabled={!canAdd}
                onClick={onChangeLocation}
              >
                Change
              </button>
            )}
          </div>
        )}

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
            <p>Add a code here, or attach 2FA to an entry from its detail pane, and its live code will appear here.</p>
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
                  <div className="home-db-path" title={databaseLocation(db)}>{databaseLocation(db)}</div>
                </div>
                <span className="home-db-state locked">Locked</span>
                <button className="btn-accent home-db-action" onClick={() => onUnlockDatabase(db)}>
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

// Open database, as a page in the main window (no popup): the picker for a new
// file at the top, and every database opened before below, as on Home.
function OpenDatabasePane({ databases, mobile, onOpen, onBrowse, onNewDatabase }) {
  return (
    <div className="pane open-db" role="region" aria-label="Open database">
      <div className="totp-scroll">
        <div className={"totp-head" + (mobile ? " mobile-compact" : "")}>
          <div className="home-badge"><Icon name="file" size={24} /></div>
          <div className="page-head-text">
            {!mobile && <h2>Open database</h2>}
            <p>Choose a KeePass <span className="mono">.kdbx</span> file. Trove opens it where it is, on this device or in a synced folder, and keeps it in your list.</p>
          </div>
        </div>

        <div className="open-db-actions">
          <button className="btn-primary open-db-browse" onClick={onBrowse}>
            <Icon name="folder" size={15} /> {mobile ? "Choose from Files…" : "Choose file…"}
          </button>
          <button className="btn-ghost open-db-new" onClick={onNewDatabase}>
            <Icon name="plus" size={15} /> New database
          </button>
        </div>

        {databases.length > 0 && (
          <section className="open-db-recent" aria-label="Opened before">
            <div className="home-section-head">
              <div>
                <div className="home-sec-label">Opened before</div>
                <div className="home-sec-sub">{databases.length} {databases.length === 1 ? "database" : "databases"}</div>
              </div>
            </div>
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
                      <div className="home-db-path" title={databaseLocation(db)}>{databaseLocation(db)}</div>
                    </div>
                    <span className={"home-db-state" + (db.readOnly ? " read-only" : locked ? " locked" : " unlocked")}>
                      {db.readOnly ? "Read only" : locked ? "Locked" : "Unlocked"}
                    </span>
                    <button className={"btn-" + (locked ? "accent" : "ghost") + " home-db-action"} onClick={() => onOpen(db)}>
                      <Icon name={locked ? "unlock" : "folder"} size={14} /> {locked ? "Unlock" : "Open"}
                    </button>
                  </div>
                );
              })}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}

function MobileHeader({ onHome, onSettings, onSwitcher, hasDatabases, version }) {
  return (
    <header className="mobile-header">
      {/* The brand is a Home button too, as in most apps. */}
      <button type="button" className="mobile-brand" aria-label="Trove home" title="Home" onClick={onHome}>
        <img src="/favicon.svg" alt="" width="38" height="38" />
        <span className="mobile-brand-text">
          <span className="mobile-brand-name">Trove</span>
          {version && <span className="mobile-brand-version" title={`Trove ${version}`}>{version}</span>}
        </span>
      </button>
      <div className="mobile-header-actions">
        <button type="button" className="mobile-header-btn" aria-label="Home" title="Home" onClick={onHome}>
          <Icon name="home" size={28} />
        </button>
        {hasDatabases && (
          <button type="button" className="mobile-header-btn" aria-label="Databases" title="Switch database" onClick={onSwitcher}>
            <Icon name="unlock" size={28} />
          </button>
        )}
        <button type="button" className="mobile-header-btn" aria-label="Settings" title="Settings" onClick={onSettings}>
          <Icon name="gear" size={28} />
        </button>
      </div>
    </header>
  );
}

export { Home, TwoFactorList, MobileHeader, OpenDatabasePane };
