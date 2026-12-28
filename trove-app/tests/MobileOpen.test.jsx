// Phone-sized layout: one pane at a time with a way back. Also the iOS / macOS
// document-open path: a .kdbx URL queued by the backend is registered as a
// locked database and selected.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(() => Promise.resolve()) }));

let eventHandlers;
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn((name, handler) => {
    eventHandlers[name] = handler;
    return Promise.resolve(() => { delete eventHandlers[name]; });
  }),
}));

vi.mock('../src/api.js', () => ({
  entryCapabilities: vi.fn(() => Promise.resolve([])),
  groupCapabilities: vi.fn(() => Promise.resolve([])),
  listDatabases: vi.fn(),
  primaryDatabaseStatus: vi.fn(() => Promise.resolve({ path: '/app/Trove.kdbx', exists: true })),
  setDatabaseAutoOpen: vi.fn(),
  autoOpenDatabases: vi.fn(),
  registerDatabase: vi.fn(),
  takeOpenedUrls: vi.fn(),
  createDatabase: vi.fn(),
  unlockDatabase: vi.fn(),
  lockDatabase: vi.fn(),
  listEntries: vi.fn(),
  listGroups: vi.fn(),
  setFavorite: vi.fn(),
  setGroupTags: vi.fn(),
  createGroup: vi.fn(),
  getField: vi.fn(),
  getEntryDetail: vi.fn(),
  getTotp: vi.fn(),
  getDatabaseMetadata: vi.fn(),
  setDatabaseMetadata: vi.fn(),
  setCustomAttribute: vi.fn(),
  removeCustomAttribute: vi.fn(),
  saveEntry: vi.fn(),
  deleteEntry: vi.fn(),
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
}));

import * as api from '../src/api.js';
import App from '../src/App.jsx';

const ENTRIES = [
  { id: 'e1', path: 'infra/prod/postgres', title: 'postgres', group: ['infra', 'prod'], groupPath: 'infra/prod', username: 'trove_app', url: 'postgres://db.prod', type: 'db', entryType: 'db', strength: 93, pwLen: 20, fav: false, created: '2025-02-01T09:00:00Z', modified: '2026-07-01T06:20:00Z', attachmentNames: [] },
];
const DETAIL = { notes: 'primary db', fields: [], password: 'secret' };
const OPEN_DATABASE = { id: 'v1', name: 'Personal', file: 'personal.kdbx', path: '/databases/personal.kdbx', locked: false };
const NEW_LOCKED = { id: 'v2', name: 'My Vault', file: 'My Vault.kdbx', path: '/private/var/mobile/Containers/Data/Application/A/inbox/My Vault.kdbx', locked: true };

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
  eventHandlers = {};
  setMobile(false);
  try { localStorage.clear(); } catch { /* happy-dom has it */ }
  api.buildInfo.mockResolvedValue({ version: '0.28.1', mode: '', commit: '' });
  api.getSettings.mockResolvedValue({ idleLockMinutes: 5 });
  api.setSettings.mockResolvedValue(undefined);
  api.databaseChangedOnDisk.mockResolvedValue(false);
  api.biometricStatus.mockResolvedValue({ available: false, enrolled: false });
  api.listDatabases.mockResolvedValue([OPEN_DATABASE]);
  api.listEntries.mockResolvedValue(ENTRIES);
  api.listGroups.mockResolvedValue([]);
  api.getEntryDetail.mockResolvedValue(DETAIL);
  api.getField.mockResolvedValue(DETAIL.password);
  api.setFavorite.mockResolvedValue(ENTRIES);
  api.takeOpenedUrls.mockResolvedValue([]);
});
afterEach(() => { window.matchMedia = originalMatchMedia; });

async function openFromHome(container) {
  const card = await waitFor(() => {
    const el = container.querySelector('.home-db-card');
    if (!el) throw new Error('no home database card yet');
    return el;
  });
  fireEvent.click(card.querySelector('.home-db-action'));
}

describe('phone layout', () => {
  it('keeps the desktop three panes, with Home in the center by default, on a wide window', async () => {
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.pane.home')).toBeTruthy());
    expect(container.querySelector('.body').classList.contains('mobile')).toBe(false);
    expect(container.querySelector('.mobile-bar')).toBeFalsy();
    expect(container.querySelector('.mobile-header')).toBeFalsy();
    expect(container.querySelector('.body .pane.sidebar')).toBeTruthy();
    expect(container.querySelector('.body .pane.home')).toBeTruthy();
    expect(container.querySelector('.body .pane.detail')).toBeTruthy();
    expect(container.querySelector('.list .erow')).toBeFalsy();

    // Opening a database restores the classic entry list and detail pane.
    await openFromHome(container);
    await waitFor(() => expect(container.querySelectorAll('.list .erow')).toHaveLength(1));
    expect(container.querySelector('.body .pane.list')).toBeTruthy();
    expect(container.querySelector('.body .pane.detail')).toBeTruthy();

    // Home is reachable again from the sidebar navigation.
    fireEvent.click([...container.querySelectorAll('.sb-nav-btn')].find((b) => b.textContent.includes('Home')));
    await waitFor(() => expect(container.querySelector('.pane.home')).toBeTruthy());
  });

  it('defaults to Home single-pane, then navigates folders, list, detail and back Home', async () => {
    setMobile(true);
    const { container } = render(<App />);
    const body = await waitFor(() => {
      const el = container.querySelector('.body');
      if (!el) throw new Error('no body yet');
      return el;
    });
    await waitFor(() => expect(container.querySelector('.pane.home')).toBeTruthy());
    expect(body.classList.contains('mobile')).toBe(true);
    expect(body.dataset.pane).toBe('home');
    // Home has no redundant bar title/heading; the persistent header is enough.
    expect(container.querySelector('.mobile-bar')).toBeFalsy();
    expect(container.querySelector('.pane.home h2')).toBeFalsy();
    expect(container.querySelector('.mobile-header')).toBeTruthy();
    expect(container.querySelector('.mobile-header').textContent).toContain('Trove');

    // Home -> open the database -> its entry list.
    await openFromHome(container);
    await waitFor(() => expect(body.dataset.pane).toBe('list'));
    await waitFor(() => expect(container.querySelector('.mobile-bar')).toBeTruthy());
    await waitFor(() => expect(container.querySelectorAll('.list .erow')).toHaveLength(1));

    // List -> folders, then pick a folder and return to its list.
    fireEvent.click(container.querySelector('.mobile-back[aria-label="Show folders"]'));
    await waitFor(() => expect(body.dataset.pane).toBe('groups'));
    fireEvent.click(container.querySelector('.mobile-action'));
    await waitFor(() => expect(body.dataset.pane).toBe('list'));

    // List -> detail for the picked entry, then back to the list.
    fireEvent.click(container.querySelector('.list .erow'));
    await waitFor(() => expect(body.dataset.pane).toBe('detail'));
    expect(container.querySelector('.mobile-title').textContent).toBe('postgres');
    expect(container.querySelector('.detail .dt-title').textContent).toBe('postgres');
    fireEvent.click(container.querySelector('.mobile-back[aria-label="Back to entries"]'));
    await waitFor(() => expect(body.dataset.pane).toBe('list'));

    // Return Home from the mobile navigation control.
    fireEvent.click(container.querySelector('.mobile-home[aria-label="Home"]'));
    await waitFor(() => expect(body.dataset.pane).toBe('home'));
    expect(container.querySelector('.pane.home')).toBeTruthy();
  });

  it('skips the Folders screen when a database has no subfolders', async () => {
    setMobile(true);
    api.listEntries.mockResolvedValue([{ ...ENTRIES[0], group: [], groupPath: '', path: 'postgres' }]);
    const { container } = render(<App />);
    const body = await waitFor(() => {
      const el = container.querySelector('.body');
      if (!el) throw new Error('no body yet');
      return el;
    });
    await openFromHome(container);
    await waitFor(() => expect(body.dataset.pane).toBe('list'));
    expect(container.querySelector('.mobile-back[aria-label="Show folders"]')).toBeNull();
    expect(container.querySelector('.mobile-title')).toHaveTextContent('Personal');
    expect(container.querySelectorAll('.list .erow')).toHaveLength(1);
  });

  it('keeps the persistent mobile header across Home, 2FA, database views and Settings', async () => {
    setMobile(true);
    api.listEntries.mockResolvedValue([{ ...ENTRIES[0], hasTotp: true }]);
    api.getTotp.mockResolvedValue({ code: '012345', period: 30, validForSecs: 30 });
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.pane.home')).toBeTruthy());
    const header = container.querySelector('.mobile-header');
    expect(header).toBeTruthy();
    const icon = header.querySelector('.mobile-brand img');
    expect(icon).toBeTruthy();
    expect(icon.getAttribute('width')).toBe('38');
    expect(icon.getAttribute('height')).toBe('38');
    expect(header.querySelector('.mobile-brand-name').textContent).toBe('Trove');
    expect(header.textContent).toContain('Trove');
    expect(header.querySelector('[aria-label="Home"]')).toBeTruthy();
    // 2FA and Open database live on Home, so the header does not repeat them.
    expect(header.querySelector('[aria-label="Two-Factor Authentication"]')).toBeFalsy();
    expect(header.querySelector('[aria-label="Open database"]')).toBeFalsy();
    expect(header.querySelector('[aria-label="Settings"]')).toBeTruthy();
    // Theme convenience controls stay out of the mobile header and live in Settings.
    expect(header.querySelector('[aria-label*="theme" i]')).toBeNull();
    expect([...header.querySelectorAll('button')].some((b) => /theme|light|dark/i.test(b.textContent + b.getAttribute('aria-label')))).toBe(false);

    // Home's View all opens the codes list, still under the header.
    await waitFor(() => expect(container.querySelector('.home-view-all')).toBeTruthy());
    fireEvent.click(container.querySelector('.home-view-all'));
    await waitFor(() => expect(container.querySelector('.pane.totp')).toBeTruthy());
    expect(container.querySelector('.mobile-header')).toBeTruthy();
    expect(container.querySelector('.mobile-title').textContent).toBe('Two-Factor Authentication');
    // The page title is in the mobile bar; the page body does not repeat it.
    expect(container.querySelector('.totp-head h2')).toBeFalsy();
    await waitFor(() => expect(container.querySelector('.totp-code')?.textContent).toContain('012 345'));

    // Header Home returns to Home, then database list/detail views keep the header too.
    fireEvent.click(header.querySelector('[aria-label="Home"]'));
    await openFromHome(container);
    await waitFor(() => expect(container.querySelector('.pane.list')).toBeTruthy());
    expect(container.querySelector('.mobile-header')).toBeTruthy();

    // Settings view keeps the header and owns the theme options.
    fireEvent.click(container.querySelector('.mobile-header [aria-label="Settings"]'));
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Settings' })).toBeInTheDocument());
    expect(container.querySelector('.mobile-header')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Light' }));
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe('light'));
  });

  it('header Home and the brand close an open dialog and go Home', async () => {
    setMobile(true);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelector('.pane.home')).toBeTruthy());
    await openFromHome(container);
    await waitFor(() => expect(container.querySelector('.pane.list')).toBeTruthy());
    const header = container.querySelector('.mobile-header');
    const body = container.querySelector('.body');
    const settingsHeading = () => screen.queryByRole('heading', { name: 'Settings' });

    // Header Home with Settings open: Settings closes and Home shows.
    fireEvent.click(header.querySelector('[aria-label="Settings"]'));
    await waitFor(() => expect(settingsHeading()).toBeInTheDocument());
    fireEvent.click(header.querySelector('[aria-label="Home"]'));
    await waitFor(() => expect(settingsHeading()).toBeNull());
    expect(body.dataset.pane).toBe('home');

    // The Trove brand is a Home button too, and closes Settings the same way.
    await openFromHome(container);
    await waitFor(() => expect(body.dataset.pane).toBe('list'));
    fireEvent.click(header.querySelector('[aria-label="Settings"]'));
    await waitFor(() => expect(settingsHeading()).toBeInTheDocument());
    const brand = header.querySelector('button.mobile-brand');
    expect(brand).toHaveAttribute('aria-label', 'Trove home');
    fireEvent.click(brand);
    await waitFor(() => expect(settingsHeading()).toBeNull());
    expect(body.dataset.pane).toBe('home');

    // Header actions replace each other instead of stacking dialogs.
    fireEvent.click(header.querySelector('[aria-label="Databases"]'));
    await waitFor(() => expect(container.querySelector('.popover.vsw')).toBeTruthy());
    fireEvent.click(header.querySelector('[aria-label="Settings"]'));
    await waitFor(() => expect(settingsHeading()).toBeInTheDocument());
    expect(container.querySelector('.popover.vsw')).toBeNull();
    fireEvent.click(header.querySelector('[aria-label="Databases"]'));
    await waitFor(() => expect(container.querySelector('.popover.vsw')).toBeTruthy());
    expect(settingsHeading()).toBeNull();
  });
});

describe('opening a .kdbx handed over by the OS', () => {
  it('registers a queued file URL on launch as locked and selects it', async () => {
    api.listDatabases.mockResolvedValue([]);
    api.registerDatabase.mockResolvedValue(NEW_LOCKED);
    api.takeOpenedUrls.mockResolvedValue(['file:///private/var/mobile/Containers/Data/Application/A/inbox/My%20Vault.kdbx']);
    const { container } = render(<App />);
    await waitFor(() => expect(api.registerDatabase).toHaveBeenCalledWith('file:///private/var/mobile/Containers/Data/Application/A/inbox/My%20Vault.kdbx'));
    await waitFor(() => expect(container.querySelector('.win-database-name')).toHaveTextContent('My Vault.kdbx'));
    expect(container.textContent).toContain('Unlock My Vault');
  });

  it('drains a newly opened URL when the backend event arrives', async () => {
    api.registerDatabase.mockResolvedValue(NEW_LOCKED);
    api.takeOpenedUrls
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce(['file:///private/var/mobile/Containers/Data/Application/A/inbox/My%20Vault.kdbx']);
    const { container } = render(<App />);
    await waitFor(() => expect(eventHandlers['trove-open-database']).toBeTruthy());
    await waitFor(() => expect(api.takeOpenedUrls).toHaveBeenCalled());
    eventHandlers['trove-open-database']({ payload: 'file:///private/var/mobile/Containers/Data/Application/A/inbox/My%20Vault.kdbx' });
    await waitFor(() => expect(api.registerDatabase).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(container.querySelector('.win-database-name')).toHaveTextContent('My Vault.kdbx'));
    expect(api.registerDatabase).toHaveBeenCalledWith('file:///private/var/mobile/Containers/Data/Application/A/inbox/My%20Vault.kdbx');
  });
});
