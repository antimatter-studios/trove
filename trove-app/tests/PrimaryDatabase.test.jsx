import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }));
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(() => Promise.resolve(() => {})),
}));
vi.mock('@tauri-apps/api/window', () => ({
  getCurrentWindow: () => ({
    startDragging: () => Promise.resolve(),
    toggleMaximize: () => Promise.resolve(),
  }),
}));
vi.mock('../src/api.js', () => ({
  takeOpenedUrls: vi.fn(() => Promise.resolve([])),
  entryCapabilities: vi.fn(() => Promise.resolve([])),
  groupCapabilities: vi.fn(() => Promise.resolve([])),
  listDatabases: vi.fn(),
  primaryDatabaseStatus: vi.fn(),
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
  getDatabaseMetadata: vi.fn(),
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
  decodeTotpQr: vi.fn(),
  parseTotpUri: vi.fn(),
  setEntryTotp: vi.fn(),
  addTotpEntry: vi.fn(),
  setTotpLocation: vi.fn(),
}));

import * as api from '../src/api.js';
import App from '../src/App.jsx';

const ENTRY = {
  id: 'e1', title: 'GitHub', path: '2FA/GitHub', group: ['2FA'], groupPath: '2FA',
  username: 'alice@example.org', url: '', type: 'totp', entryType: 'totp',
  strength: 0, pwLen: 0, hasTotp: true, fav: false,
  created: '2025-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', attachmentNames: [],
};
const PRIMARY = {
  id: 'p1', name: 'Trove', file: 'Trove.kdbx', path: '/app/Trove.kdbx',
  locked: true, primary: true, autoOpen: true, readOnly: false,
};
const WORK = {
  id: 'v2', name: 'Work', file: 'work.kdbx', path: '/db/work.kdbx',
  locked: true, primary: false, autoOpen: true, readOnly: false,
};
const PLAIN = {
  id: 'v3', name: 'Plain', file: 'plain.kdbx', path: '/db/plain.kdbx',
  locked: true, primary: false, autoOpen: false, readOnly: false,
};

beforeEach(() => {
  vi.clearAllMocks();
  api.buildInfo.mockResolvedValue({ version: '0.32.10', mode: 'dev', commit: 'abc12345' });
  api.getSettings.mockResolvedValue({ systemAgent: false, idleLockMinutes: 5, materialize: false });
  api.setSettings.mockResolvedValue(undefined);
  api.databaseChangedOnDisk.mockResolvedValue(false);
  api.biometricStatus.mockResolvedValue({ available: true, enrolled: true });
  api.biometricEnroll.mockResolvedValue(undefined);
  api.listEntries.mockResolvedValue([]);
  api.listGroups.mockResolvedValue([]);
  api.getEntryDetail.mockResolvedValue({ notes: '', fields: [], password: '', hasTotp: false });
  api.getDatabaseMetadata.mockResolvedValue({ troveUuid: null });
  api.entryCapabilities.mockResolvedValue([]);
  api.groupCapabilities.mockResolvedValue([]);
  api.primaryDatabaseStatus.mockResolvedValue({ path: '/app/Trove.kdbx', exists: true });
  api.setDatabaseAutoOpen.mockImplementation(async (id, enabled) => ({ id, autoOpen: enabled }));
  api.autoOpenDatabases.mockResolvedValue([]);
  api.setTotpLocation.mockResolvedValue({ moved: 0, fromDatabaseId: null });
});

describe('built-in primary database', () => {
  it('shows "Built-in database" instead of its app-data path everywhere', async () => {
    api.listDatabases.mockResolvedValue([{ ...PRIMARY, autoOpen: false }]);
    const first = render(<App />);
    await waitFor(() => expect(first.container.querySelector('.home-db-path')).toHaveTextContent('Built-in database'));
    expect(first.container.querySelector('.win-database-name')).toHaveTextContent('Built-in database');
    expect(first.container.querySelector('.home-db-card .home-db-path')).not.toHaveTextContent('/app/Trove.kdbx');
    first.unmount();

    api.listDatabases.mockResolvedValue([PRIMARY]);
    api.autoOpenDatabases.mockResolvedValue(null);
    api.biometricStatus.mockResolvedValue({ available: false, enrolled: false });
    const second = render(<App />);
    const chip = await waitFor(() => {
      const el = second.container.querySelector('.unlock-card .vc-path');
      if (!el) throw new Error('no unlock chip yet');
      return el;
    });
    expect(chip).toHaveTextContent('Built-in database');
    expect(second.container.textContent).not.toContain('/app/Trove.kdbx');
  });

  it('cannot be dismissed before the built-in database is created', async () => {
    api.listDatabases.mockResolvedValue([]);
    api.primaryDatabaseStatus.mockResolvedValue({ path: '/app/Trove.kdbx', exists: false });
    setStableUnlocked();
    render(<App />);
    const dialog = await screen.findByRole('dialog', { name: 'Set up built-in database' });
    expect(within(dialog).queryByRole('button', { name: 'Close' })).toBeNull();
    expect(within(dialog).queryByRole('button', { name: 'Later' })).toBeNull();
    fireEvent.mouseDown(document.querySelector('.scrim'));
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByRole('dialog', { name: 'Set up built-in database' })).toBeInTheDocument();
  });

  it('sets up the built-in database with a master password and makes it the default 2FA home', async () => {
    api.listDatabases.mockResolvedValue([]);
    api.primaryDatabaseStatus.mockResolvedValue({ path: '/app/Trove.kdbx', exists: false });
    api.createDatabase.mockResolvedValue({
      id: 'p1', name: 'Trove', file: 'Trove.kdbx', path: '/app/Trove.kdbx',
      locked: false, primary: true, autoOpen: true, readOnly: false,
    });
    setStableUnlocked();

    render(<App />);
    const dialog = await screen.findByRole('dialog', { name: 'Set up built-in database' });
    fireEvent.change(within(dialog).getByLabelText('Master password for the built-in database'), { target: { value: 'primary pass' } });
    fireEvent.change(within(dialog).getByLabelText('Confirm password'), { target: { value: 'primary pass' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create built-in database' }));

    await waitFor(() => expect(api.createDatabase).toHaveBeenCalledWith('/app/Trove.kdbx', 'primary pass'));
    await waitFor(() => expect(api.setDatabaseAutoOpen).toHaveBeenCalledWith('p1', true));
    await waitFor(() => expect(api.setTotpLocation).toHaveBeenCalledWith('p1', '2FA'));
    expect(await screen.findByText('Built-in database created')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Set up built-in database' })).toBeNull());
    await waitFor(() => expect(document.querySelector('.pane.list')).toBeTruthy());
  });
});

function setStableUnlocked() {
  api.listDatabases.mockResolvedValue([]);
  api.listEntries.mockResolvedValue([]);
  api.listGroups.mockResolvedValue([]);
}

describe('single-biometric auto-open', () => {
  it('authenticates once and opens the built-in database and every authorized database', async () => {
    api.listDatabases.mockResolvedValue([PRIMARY, WORK, PLAIN]);
    api.autoOpenDatabases.mockResolvedValue([
      { id: 'p1', entries: [ENTRY] },
      { id: 'v2', entries: [{ ...ENTRY, id: 'e2', title: 'Work code' }] },
    ]);
    render(<App />);

    await waitFor(() => expect(api.autoOpenDatabases).toHaveBeenCalledTimes(1));
    expect(api.biometricUnlock).not.toHaveBeenCalled();
    expect(api.listGroups).toHaveBeenCalledWith('v2');
    expect(api.listGroups).toHaveBeenCalledWith('p1');
    await waitFor(() => expect(document.querySelector('.pane.home')).toBeTruthy());
    expect(document.querySelector('.pane.list')).toBeNull();
    expect(document.querySelector('.home-db-card .home-db-name')).toHaveTextContent('Trove');
  });

  it('lands on Home after Touch ID unlocks the built-in database', async () => {
    api.listDatabases.mockResolvedValue([{ ...PRIMARY, autoOpen: false }]);
    api.biometricStatus.mockResolvedValue({ available: true, enrolled: true });
    api.biometricUnlock.mockResolvedValue([ENTRY]);
    api.getTotp.mockResolvedValue({ code: '012345', period: 30, validForSecs: 30 });
    render(<App />);

    const card = await waitFor(() => {
      const el = document.querySelector('.home-db-card');
      if (!el) throw new Error('no home database card yet');
      return el;
    });
    fireEvent.click(card.querySelector('.home-db-action'));
    await waitFor(() => expect(api.biometricUnlock).toHaveBeenCalledWith('p1'));
    await waitFor(() => expect(document.querySelector('.pane.home')).toBeTruthy());
    expect(document.querySelector('.pane.list')).toBeNull();
  });

  it('falls back to the unlock screen for the built-in database when authentication is cancelled', async () => {
    api.listDatabases.mockResolvedValue([PRIMARY, WORK]);
    api.autoOpenDatabases.mockResolvedValue(null);
    const { container } = render(<App />);

    await waitFor(() => expect(api.autoOpenDatabases).toHaveBeenCalledTimes(1));
    const card = await waitFor(() => {
      const el = container.querySelector('.unlock-card');
      if (!el) throw new Error('no unlock card yet');
      return el;
    });
    expect(card.querySelector('.vc-name')).toHaveTextContent('Trove');
    expect(card.querySelector('.ul-field input')).toBeTruthy();
    expect(api.biometricUnlock).not.toHaveBeenCalled();
  });

  it('lets an existing database be authorized for auto-open while unlocking it', async () => {
    api.listDatabases.mockResolvedValue([{ ...WORK, autoOpen: false }]);
    api.biometricStatus.mockResolvedValue({ available: true, enrolled: false });
    api.unlockDatabase.mockResolvedValue([ENTRY]);
    render(<App />);

    const card = await waitFor(() => {
      const el = document.querySelector('.home-db-card');
      if (!el) throw new Error('no database card yet');
      return el;
    });
    fireEvent.click(card.querySelector('.home-db-action'));
    const input = await waitFor(() => {
      const el = document.querySelector('.unlock-card .ul-field input');
      if (!el) throw new Error('no unlock input yet');
      return el;
    });
    const checkbox = document.querySelector('.ul-autoopen input');
    expect(checkbox).toBeTruthy();
    fireEvent.click(checkbox);
    fireEvent.change(input, { target: { value: 'correct horse' } });
    fireEvent.submit(document.querySelector('.unlock-card'));

    await waitFor(() => expect(api.unlockDatabase).toHaveBeenCalledWith('v2', 'correct horse'));
    await waitFor(() => expect(api.setDatabaseAutoOpen).toHaveBeenCalledWith('v2', true));
    await waitFor(() => expect(document.querySelector('.pane.list')).toBeTruthy());
  });
});
