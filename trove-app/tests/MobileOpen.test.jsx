// Phone-sized layout: one pane at a time with a way back. Also the iOS / macOS
// document-open path: a .kdbx URL queued by the backend is registered as a
// locked database and selected.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { fireEvent, render, waitFor } from '@testing-library/react';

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

describe('phone layout', () => {
  it('keeps the desktop three panes and no mobile bar on a wide window', async () => {
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelectorAll('.list .erow')).toHaveLength(1));
    expect(container.querySelector('.body').classList.contains('mobile')).toBe(false);
    expect(container.querySelector('.mobile-bar')).toBeFalsy();
    expect(container.querySelector('.body .pane.sidebar')).toBeTruthy();
    expect(container.querySelector('.body .pane.list')).toBeTruthy();
    expect(container.querySelector('.body .pane.detail')).toBeTruthy();
  });

  it('shows one pane at a time with navigation between folders, list and detail', async () => {
    setMobile(true);
    const { container } = render(<App />);
    await waitFor(() => expect(container.querySelectorAll('.list .erow')).toHaveLength(1));
    const body = container.querySelector('.body');
    expect(body.classList.contains('mobile')).toBe(true);
    expect(body.dataset.pane).toBe('list');
    expect(container.querySelector('.mobile-bar')).toBeTruthy();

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
