// Home landing view and the Two-Factor Authentication codes list.
import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(() => Promise.resolve()) }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(() => Promise.resolve(() => {})) }));
vi.mock('@tauri-apps/api/window', () => ({
  getCurrentWindow: () => ({ startDragging: () => Promise.resolve(), toggleMaximize: () => Promise.resolve() }),
}));

vi.mock('../src/api.js', () => ({
  takeOpenedUrls: vi.fn(() => Promise.resolve([])),
  entryCapabilities: vi.fn(() => Promise.resolve([])),
  groupCapabilities: vi.fn(() => Promise.resolve([])),
  listDatabases: vi.fn(),
  primaryDatabaseStatus: vi.fn(() => Promise.resolve({ path: '/app/Trove.kdbx', exists: true })),
  setDatabaseAutoOpen: vi.fn(),
  autoOpenDatabases: vi.fn(),
  registerDatabase: vi.fn(),
  createDatabase: vi.fn(),
  unlockDatabase: vi.fn(),
  lockDatabase: vi.fn(),
  listEntries: vi.fn(),
  listGroups: vi.fn(),
  setGroupTags: vi.fn(),
  createGroup: vi.fn(),
  getField: vi.fn(),
  getEntryDetail: vi.fn(),
  getTotp: vi.fn(),
  getDatabaseMetadata: vi.fn(() => Promise.resolve({ troveUuid: null })),
  setDatabaseMetadata: vi.fn(),
  setCustomAttribute: vi.fn(),
  removeCustomAttribute: vi.fn(),
  saveEntry: vi.fn(),
  deleteEntry: vi.fn(),
  setFavorite: vi.fn(),
  getSettings: vi.fn(),
  buildInfo: vi.fn(),
  setAgentKey: vi.fn(),
  setSettings: vi.fn(),
  databaseChangedOnDisk: vi.fn(),
  reloadDatabase: vi.fn(),
  biometricStatus: vi.fn(),
  biometricUnlock: vi.fn(),
  biometricEnroll: vi.fn(),
  biometricForget: vi.fn(),
  getEntryRevisions: vi.fn(),
  listRevisionEntries: vi.fn(),
  applyEntryRevision: vi.fn(),
  setEntryTotp: vi.fn(),
  parseTotpUri: vi.fn(),
  decodeTotpQr: vi.fn(),
}));

import * as api from '../src/api.js';
import { open as openDialog } from '@tauri-apps/plugin-dialog';
import App from '../src/App.jsx';

const ENTRY = {
  id: 'e1', path: 'work/github', title: 'GitHub', group: ['work'], groupPath: 'work',
  username: 'alice@example.org', url: 'https://github.com', type: 'login', entryType: 'login',
  strength: 90, pwLen: 24, fav: false, hasTotp: true, issuer: 'GitHub',
  created: '2025-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', attachmentNames: [],
};
const PLAIN_ENTRY = { ...ENTRY, id: 'e2', path: 'work/mail', title: 'Mail', username: 'bob', hasTotp: false };
const DETAIL = { notes: '', fields: [], password: 'secret' };
const UNLOCKED = { id: 'v1', name: 'Work', file: 'work.kdbx', path: '/db/work.kdbx', locked: false };
const LOCKED = { id: 'v2', name: 'Personal', file: 'personal.kdbx', path: '/db/personal.kdbx', locked: true };

const originalMatchMedia = window.matchMedia;
function setMobile(mobile) {
  window.matchMedia = vi.fn((query) => ({
    matches: mobile && query.includes('max-width: 900px'),
    media: query,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
  }));
}

beforeEach(() => {
  vi.clearAllMocks();
  api.buildInfo.mockResolvedValue({ version: '0.30.0', buildNumber: '1', mode: '', commit: '' });
  api.getSettings.mockResolvedValue({ systemAgent: false, systemAgentLifetime: 900, systemAgentConfirm: false, materialize: false, idleLockMinutes: 5 });
  api.setSettings.mockResolvedValue(undefined);
  api.databaseChangedOnDisk.mockResolvedValue(false);
  api.biometricStatus.mockResolvedValue({ available: false, enrolled: false });
  api.listEntries.mockResolvedValue([ENTRY, PLAIN_ENTRY]);
  api.listGroups.mockResolvedValue([]);
  api.getEntryDetail.mockResolvedValue(DETAIL);
  api.getField.mockResolvedValue('secret');
});
afterEach(() => { vi.useRealTimers(); window.matchMedia = originalMatchMedia; });

describe('Home landing view', () => {
  it('shows registered databases with lock state, quick actions and a prominent 2FA entry point', async () => {
    api.listDatabases.mockResolvedValue([UNLOCKED, LOCKED]);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelectorAll('.home-db-card')).toHaveLength(2));
    expect(container.querySelector('.pane.home')).toBeTruthy();
    expect(container.querySelector('.home-db-card[data-database-id="v1"]')).toHaveTextContent('Work');
    expect(container.querySelector('.home-db-card[data-database-id="v1"]')).toHaveTextContent('Unlocked');
    expect(container.querySelector('.home-db-card[data-database-id="v2"]')).toHaveTextContent('Personal');
    expect(container.querySelector('.home-db-card[data-database-id="v2"]')).toHaveTextContent('Locked');
    expect(container.querySelector('.home-db-card[data-database-id="v2"] .home-db-action')).toHaveTextContent('Unlock');
    expect(container.querySelector('.home-totp .home-sec-label')).toHaveTextContent('Two-Factor Authentication');
    expect(container.querySelector('.home-totp .home-view-all')).toHaveTextContent('View all');
    expect(container.textContent).toContain('Open database');
    expect(container.textContent).toContain('New database');
  });

  it('opens an unlocked database from its card and returns Home from desktop navigation', async () => {
    api.listDatabases.mockResolvedValue([UNLOCKED]);
    const { container } = render(<App />);
    const card = await waitFor(() => {
      const el = container.querySelector('.home-db-card');
      if (!el) throw new Error('no card');
      return el;
    });
    fireEvent.click(card.querySelector('.home-db-action'));
    await waitFor(() => expect(container.querySelector('.pane.list')).toBeTruthy());
    expect(container.querySelectorAll('.list .erow')).toHaveLength(2);

    fireEvent.click([...container.querySelectorAll('.sb-nav-btn')].find((b) => b.textContent.includes('Home')));
    await waitFor(() => expect(container.querySelector('.pane.home')).toBeTruthy());
  });

  it('opens the Unlock screen from a locked database card', async () => {
    api.listDatabases.mockResolvedValue([LOCKED]);
    const { container } = render(<App />);
    const card = await waitFor(() => {
      const el = container.querySelector('.home-db-card[data-database-id="v2"]');
      if (!el) throw new Error('no card');
      return el;
    });
    fireEvent.click(card.querySelector('.home-db-action'));
    await waitFor(() => expect(container.querySelector('.unlock-card .ul-field input')).toBeTruthy());
    expect(container.querySelector('.win-database-name')).toHaveTextContent('personal.kdbx');
  });

  it('asks the picker for the original file, not a temporary copy, when browsing for a database', async () => {
    // On iPhone a copy lives in a folder iOS clears, so opened databases
    // vanished after every update; "scoped" keeps the file where it is.
    api.listDatabases.mockResolvedValue([LOCKED]);
    openDialog.mockResolvedValue(null);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.home-open')).toBeTruthy());
    fireEvent.click(container.querySelector('.home-open'));
    fireEvent.click(await screen.findByRole('button', { name: /Choose file/ }));
    await waitFor(() => expect(openDialog).toHaveBeenCalledTimes(1));
    expect(openDialog).toHaveBeenCalledWith(expect.objectContaining({ fileAccessMode: 'scoped', multiple: false }));
  });

  it('opens Open database as a page in the main window, not a popup', async () => {
    api.listDatabases.mockResolvedValue([LOCKED, UNLOCKED]);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.home-open')).toBeTruthy());
    fireEvent.click(container.querySelector('.home-open'));

    const pane = await waitFor(() => {
      const found = container.querySelector('.body > .pane.open-db');
      expect(found).toBeTruthy();
      return found;
    });
    expect(container.querySelector('.scrim')).toBeFalsy();
    expect(container.querySelector('.pane.home')).toBeFalsy();
    expect(pane.querySelector('h2')).toHaveTextContent('Open database');
    // The two ways in come first, then every database opened before.
    expect([...pane.querySelectorAll('.open-db-actions button')].map((b) => b.textContent.trim()))
      .toEqual(['Choose file…', 'New database']);
    expect([...pane.querySelectorAll('.home-db-name')].map((n) => n.textContent)).toEqual(['Personal', 'Work']);
  });

  it('unlocks a database from the Open database page, and Esc goes back Home', async () => {
    api.listDatabases.mockResolvedValue([LOCKED]);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.home-open')).toBeTruthy());

    fireEvent.click(container.querySelector('.home-open'));
    await waitFor(() => expect(container.querySelector('.pane.open-db')).toBeTruthy());
    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(container.querySelector('.pane.home')).toBeTruthy());
    expect(container.querySelector('.pane.open-db')).toBeFalsy();

    fireEvent.keyDown(window, { key: 'o', metaKey: true });
    await waitFor(() => expect(container.querySelector('.pane.open-db')).toBeTruthy());
    fireEvent.click(container.querySelector('.pane.open-db .home-db-action'));
    await waitFor(() => expect(container.querySelector('.pane.unlock-pane')).toBeTruthy());
    expect(container.querySelector('.pane.open-db')).toBeFalsy();
  });

  it('shows Open database as a phone page with a way back Home', async () => {
    setMobile(true);
    api.listDatabases.mockResolvedValue([LOCKED]);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.home-open')).toBeTruthy());
    fireEvent.click(container.querySelector('.home-open'));

    await waitFor(() => expect(container.querySelector('.body.mobile')).toHaveAttribute('data-pane', 'open'));
    expect(container.querySelector('.mobile-bar .mobile-title')).toHaveTextContent('Open database');
    expect(screen.getByRole('button', { name: /Choose from Files/ })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Back to home' }));
    await waitFor(() => expect(container.querySelector('.body.mobile')).toHaveAttribute('data-pane', 'home'));
  });

  it('lays the Open database page out like Home: actions under the title, no pinned footer', () => {
    const css = readFileSync(resolve(__dirname, '../src/styles.css'), 'utf8');
    expect(css).toMatch(/\.body > \.pane\.open-db \{/);
    expect(css).toMatch(/\.body\.mobile\[data-pane="open"\] > \.pane\.open-db/);
    expect(css).toMatch(/\.open-db-actions \{ display: flex;/);
  });
});

describe('Home version and mobile polish', () => {
  it('shows the build version under the brand in the phone header', async () => {
    setMobile(true);
    api.buildInfo.mockResolvedValue({ version: '0.31.0', buildNumber: '5', mode: '', commit: '' });
    api.listDatabases.mockResolvedValue([UNLOCKED]);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.mobile-header .mobile-brand-version')).toHaveTextContent('0.31.0 (5)'));
    expect(container.querySelector('.pane.home .home-version')).toBeFalsy();
  });

  it('simplifies Home on mobile: no generic title, Settings or Quick actions, with 2FA first and one set of database controls', async () => {
    setMobile(true);
    api.listDatabases.mockResolvedValue([UNLOCKED, LOCKED]);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelectorAll('.home-db-card')).toHaveLength(2));
    const home = container.querySelector('.pane.home');
    expect(home).toBeTruthy();
    // Persistent header carries the brand and Settings; Home has no bar or heading.
    const header = container.querySelector('.mobile-header');
    expect(header).toBeTruthy();
    const img = header.querySelector('.mobile-brand img');
    expect(img.getAttribute('width')).toBe('38');
    expect(img.getAttribute('height')).toBe('38');
    expect(header.querySelector('.mobile-brand-name').textContent).toBe('Trove');
    expect(header.querySelector('[aria-label="Settings"]')).toBeTruthy();
    expect(header.querySelector('[aria-label="Databases"]')).toBeTruthy();
    // Icons that only repeated Home's own controls are gone from the header.
    expect(header.querySelector('[aria-label="Two-Factor Authentication"]')).toBeFalsy();
    expect(header.querySelector('[aria-label="Open database"]')).toBeFalsy();
    expect(container.querySelector('.mobile-bar')).toBeFalsy();
    expect(home.querySelector('h2')).toBeFalsy();
    expect(home.textContent).not.toContain('Quick actions');
    expect(home.textContent).not.toContain('Settings');
    expect(home.querySelector('.home-link')).toBeFalsy();
    expect(home.querySelector('.home-hero')).toBeFalsy();

    // The Two-Factor Authentication section comes first; the version sits
    // under the brand in the header.
    const scroll = home.querySelector('.home-scroll');
    expect(scroll.firstElementChild.classList.contains('home-totp')).toBe(true);
    expect(scroll.querySelector('.home-totp .home-sec-label')).toHaveTextContent('Two-Factor Authentication');
    expect(header.querySelector('.mobile-brand-version')).toHaveTextContent('0.30.0 (1)');

    // Databases section and only one New / Open database control each.
    expect(home.querySelectorAll('.home-db-card')).toHaveLength(2);
    const buttons = [...home.querySelectorAll('button')];
    expect(buttons.filter((b) => b.textContent.trim() === 'New database')).toHaveLength(1);
    expect(buttons.filter((b) => b.textContent.trim() === 'Open database')).toHaveLength(1);
    expect(home.querySelector('.home-empty-actions')).toBeFalsy();

    // The 2FA action opens the page; its title is in the mobile bar, not repeated.
    fireEvent.click(home.querySelector('.home-view-all'));
    await waitFor(() => expect(container.querySelector('.pane.totp')).toBeTruthy());
    expect(container.querySelector('.mobile-title').textContent).toBe('Two-Factor Authentication');
    expect(container.querySelector('.totp-head h2')).toBeFalsy();

    // Returning Home still has no redundant title bar.
    fireEvent.click(container.querySelector('.mobile-header [aria-label="Home"]'));
    await waitFor(() => expect(container.querySelector('.pane.home')).toBeTruthy());
    expect(container.querySelector('.mobile-bar')).toBeFalsy();
  });

  it('keeps one empty-state with a single New / Open database pair', async () => {
    setMobile(true);
    api.listDatabases.mockResolvedValue([]);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.home-empty')).toBeTruthy());
    const home = container.querySelector('.pane.home');
    expect(home).not.toHaveTextContent('Settings');
    const buttons = [...home.querySelectorAll('button')];
    expect(buttons.filter((b) => b.textContent.trim() === 'New database')).toHaveLength(1);
    expect(buttons.filter((b) => b.textContent.trim() === 'Open database')).toHaveLength(1);
    expect(home.querySelector('.home-hero')).toBeFalsy();
    expect(home.querySelector('.mobile-bar')).toBeFalsy();
  });

  it('has viewport, overflow and header sizing rules that prevent horizontal scroll and balance the brand', () => {
    const css = readFileSync(resolve(process.cwd(), 'src/styles.css'), 'utf8');
    const html = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8');
    expect(html).toContain('viewport-fit=cover');
    expect(css).toMatch(/html, body \{[^}]*overflow-x: hidden/);
    expect(css).toMatch(/#root \{[^}]*overflow-x: hidden/);
    expect(css).toMatch(/\.mobile-brand img \{[^}]*width: 38px; height: 38px/);
    expect(css).toMatch(/\.mobile-brand-name \{[^}]*font-size: 24px/);
    // Every action button shares one base: same height, padding, radius, type
    // and centred icon+label row. Variants only change the colour.
    expect(css).toMatch(/\.btn-ghost, \.btn-primary, \.btn-danger, \.btn-accent, \.btn-lock, \.home-db-action,\s*\.ul-unlock, \.ul-touchid \{[^}]*display: inline-flex; align-items: center; justify-content: center; gap: 7px;[^}]*height: 36px; padding: 0 14px; border-radius: 8px;/);
    // On phones every standard action button gets the same 44px touch height.
    expect(css).toMatch(/\.btn-ghost, \.btn-primary, \.btn-danger, \.btn-accent, \.btn-lock, \.home-db-action \{ height: 44px; \}/);
    // One stylesheet: Database Sync's rules live in styles.css too.
    expect(existsSync(resolve(process.cwd(), 'src/revisions.css'))).toBe(false);
    expect(readFileSync(resolve(process.cwd(), 'src/DatabaseSync.jsx'), 'utf8')).not.toMatch(/import ['"][^'"]+\.css['"];/);
    // Header: even padding above and below the row, so a pressed icon never
    // touches the border, and hover only on devices that really hover.
    expect(css).toMatch(/\.mobile-header \{[^}]*padding: calc\(10px \+ env\(safe-area-inset-top, 0px\)\) 14px 10px/);
    // Header icons are 28px in 44px buttons, and the header height that
    // dialogs open below matches that row.
    expect(css).toMatch(/\.mobile-header-btn \{[^}]*width: 44px; height: 44px/);
    expect(css).toMatch(/--mobile-header-h: calc\(64px \+ env\(safe-area-inset-top, 0px\)\)/);
    expect(css).toMatch(/\.mobile-header \{[^}]*min-height: var\(--mobile-header-h\)/);
    expect(readFileSync(resolve(process.cwd(), 'src/home.jsx'), 'utf8').match(/<Icon name="(home|unlock|gear)" size=\{28\} \/>/g)).toHaveLength(3);
    // On phones dialogs and popovers are full-screen screens below the header,
    // not cards on a tappable backdrop; first-run setup covers the whole window.
    expect(css).toMatch(/\.scrim \{\s*top: var\(--mobile-header-h\);[^}]*padding: 0;[^}]*overflow: hidden/);
    expect(css).toMatch(/\.scrim\.center \{ align-items: stretch; padding: 0; \}/);
    expect(css).toMatch(/\.scrim\.center > \* \{ margin-block: 0; \}/);
    expect(css).toMatch(/\.scrim\.primary-setup \{ top: 0; z-index: 70; \}/);
    expect(css).toMatch(/\.modal, \.modal\.w420[^{]*\{[^}]*height: 100%; max-height: none;/);
    expect(css).toMatch(/\.popover, \.popover\.vsw \{[^}]*width: 100%;[^}]*height: calc\(100dvh - var\(--mobile-header-h\)\)/);
    expect(css).not.toMatch(/^\.mobile-header-btn:hover/m);
    expect(css).toMatch(/@media \(hover: hover\) \{\s*\.mobile-header-btn:hover/);
    expect(css).toMatch(/\.body\.mobile \.popover,[^}]*max-width: 100%/);
    expect(css).toMatch(/\.body\.mobile \.list-head \.lh-title,[^}]*display: none/);
    expect(css).toMatch(/\.body\.mobile \.sync-body \{[^}]*flex-direction: column/);
  });
});

describe('Two-Factor Authentication codes list', () => {
  it('lists live TOTP entries grouped by database, counts down, copies raw code and opens the entry', async () => {
    api.listDatabases.mockResolvedValue([UNLOCKED, LOCKED]);
    api.getTotp.mockResolvedValue({ code: '012345', period: 30, validForSecs: 30 });
    const write = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    try {
      const { container } = render(<App />);
      await waitFor(() => expect(container.querySelector('.home-db-card')).toBeTruthy());
      fireEvent.click(container.querySelector('.home-view-all'));
      await waitFor(() => expect(container.querySelector('.pane.totp')).toBeTruthy());
      expect(container.querySelector('.pane.home')).toBeFalsy();
      await waitFor(() => expect(container.querySelector('.totp-code')?.textContent).toBe('012 345'));
      expect(container.querySelector('.totp-group-name')).toHaveTextContent('Work');
      expect(container.querySelector('.totp-row-title')).toHaveTextContent('GitHub');
      expect(container.querySelector('.totp-row-sub')).toHaveTextContent('alice@example.org');
      expect(container.querySelector('.totp-row-sub')).toHaveTextContent('GitHub');
      expect(container.querySelector('.totp-countdown').textContent).toMatch(/^\d+s/);
      // Only the entry with TOTP is listed, not plain entries.
      expect(container.querySelectorAll('.totp-row')).toHaveLength(1);
      // Locked databases are shown with an unlock path.
      expect(container.querySelector('.totp-locked-card')).toHaveTextContent('Personal');
      expect(container.querySelector('.totp-locked-card')).toHaveTextContent('Locked');
      expect(container.querySelector('.totp-locked-card .home-db-action')).toHaveTextContent('Unlock');
      expect(container.querySelector('.totp-locked-hint')).toHaveTextContent('Unlock a database');

      fireEvent.click(screen.getByRole('button', { name: 'Copy one-time code' }));
      expect(write).toHaveBeenLastCalledWith('012345');
      expect(api.getField).not.toHaveBeenCalled();

      // Clicking the row opens the entry in its database.
      fireEvent.click(container.querySelector('.totp-row'));
      await waitFor(() => expect(container.querySelector('.pane.list')).toBeTruthy());
      await waitFor(() => expect(container.querySelector('.detail .dt-title')?.textContent).toBe('GitHub'));
    } finally {
      write.mockRestore();
    }
  });

  it('refreshes the code at rollover and stops timers on unmount', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(58_200));
    api.listDatabases.mockResolvedValue([UNLOCKED]);
    api.getTotp
      .mockResolvedValueOnce({ code: '012345', period: 30, validForSecs: 2 })
      .mockResolvedValueOnce({ code: '07081804', period: 30, validForSecs: 30 });
    const { container, unmount } = render(<App />);
    // Flush listDatabases and the lazy entry load while fake timers are off the real clock.
    for (let i = 0; i < 6; i += 1) await act(async () => { await Promise.resolve(); });
    // Home's preview row shows the live code and refreshes it at rollover.
    expect(container.querySelector('.home-totp .totp-code')?.textContent).toBe('012 345');
    await act(() => vi.advanceTimersByTimeAsync(2001));
    expect(container.querySelector('.home-totp .totp-code')?.textContent).toBe('0708 1804');
    expect(api.getTotp).toHaveBeenCalledTimes(2);
    unmount();
    await act(() => vi.advanceTimersByTimeAsync(40_000));
    expect(api.getTotp).toHaveBeenCalledTimes(2);
  });

  it('shows the empty state when no unlocked entry has a 2FA code', async () => {
    api.listDatabases.mockResolvedValue([UNLOCKED]);
    api.listEntries.mockResolvedValue([PLAIN_ENTRY]);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.home-db-card')).toBeTruthy());
    await act(async () => { await Promise.resolve(); });
    fireEvent.click(container.querySelector('.home-view-all'));
    await waitFor(() => expect(container.querySelector('.totp-empty')).toBeTruthy());
    expect(container.querySelector('.totp-empty')).toHaveTextContent('No two-factor authentication codes');
    expect(container.querySelectorAll('.totp-row')).toHaveLength(0);
  });

  it('unlocks a locked database from the 2FA view', async () => {
    api.listDatabases.mockResolvedValue([LOCKED]);
    const { container } = render(<App />);
    const card = await waitFor(() => {
      const el = container.querySelector('.home-db-card');
      if (!el) throw new Error('no card');
      return el;
    });
    fireEvent.click(card.querySelector('.home-db-action'));
    await waitFor(() => expect(container.querySelector('.unlock-card')).toBeTruthy());
    // Return Home and use the sidebar 2FA navigation instead.
    fireEvent.click([...container.querySelectorAll('.sb-nav-btn')].find((b) => b.textContent.includes('Two-Factor')));
    await waitFor(() => expect(container.querySelector('.pane.totp')).toBeTruthy());
    const locked = container.querySelector('.totp-locked-card');
    expect(locked).toHaveTextContent('Personal');
    fireEvent.click(locked.querySelector('.home-db-action'));
    await waitFor(() => expect(container.querySelector('.unlock-card .ul-field input')).toBeTruthy());
  });
});

describe('Home Two-Factor Authentication section', () => {
  const totp = (n) => ({ ...ENTRY, id: `t${n}`, path: `work/site${n}`, title: `Site ${n}`, hasTotp: true });

  it('previews the first three codes in list order and opens the full list from View all', async () => {
    api.listDatabases.mockResolvedValue([UNLOCKED]);
    api.listEntries.mockResolvedValue([totp(1), PLAIN_ENTRY, totp(2), totp(3), totp(4), totp(5)]);
    const period = 30;
    api.getTotp.mockResolvedValue({ code: '123456', period, validForSecs: period - (Math.floor(Date.now() / 1000) % period) });
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelectorAll('.home-totp .totp-row')).toHaveLength(3));
    const titles = [...container.querySelectorAll('.home-totp .totp-row-title')].map((el) => el.textContent);
    expect(titles).toEqual(['Site 1', 'Site 2', 'Site 3']);
    expect(container.querySelector('.home-totp .home-sec-sub')).toHaveTextContent('5 codes');
    await waitFor(() => expect(container.querySelector('.home-totp .totp-code')?.textContent).toBe('123 456'));

    fireEvent.click(container.querySelector('.home-totp .home-view-all'));
    await waitFor(() => expect(container.querySelector('.pane.totp')).toBeTruthy());
    await waitFor(() => expect(container.querySelectorAll('.pane.totp .totp-row')).toHaveLength(5));
  });

  it('says why there are no codes: no database, all locked, or none with 2FA', async () => {
    api.listDatabases.mockResolvedValue([]);
    const first = render(<App />);
    await waitFor(() => expect(first.container.querySelector('.home-totp-empty')).toHaveTextContent('Open a database'));
    first.unmount();

    api.listDatabases.mockResolvedValue([LOCKED]);
    const second = render(<App />);
    await waitFor(() => expect(second.container.querySelector('.home-totp-empty')).toHaveTextContent('Unlock a database'));
    second.unmount();

    api.listDatabases.mockResolvedValue([UNLOCKED]);
    api.listEntries.mockResolvedValue([PLAIN_ENTRY]);
    const third = render(<App />);
    await waitFor(() => expect(third.container.querySelector('.home-db-card')).toBeTruthy());
    await waitFor(() => expect(third.container.querySelector('.home-totp-empty')).toHaveTextContent('No one-time codes yet'));
    expect(third.container.querySelector('.home-totp .home-view-all')).toBeTruthy();
  });
});
