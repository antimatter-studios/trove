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
  decodeTotpQr: vi.fn(),
  parseTotpUri: vi.fn(),
  setEntryTotp: vi.fn(),
  addTotpEntry: vi.fn(),
  setTotpLocation: vi.fn(),
}));

import { open as openDialog } from '@tauri-apps/plugin-dialog';
import * as api from '../src/api.js';
import App from '../src/App.jsx';

const URI = 'otpauth://totp/Example%20Co%3Aalice%40example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const PREVIEW = {
  issuer: 'Example Co',
  accountLabel: 'alice@example.org',
  digits: 6,
  period: 30,
  algorithm: 'SHA1',
  uri: URI,
};
const EXISTING = {
  id: 'e1', title: 'Existing login', path: 'Existing login', group: [], groupPath: '',
  username: 'alice', url: '', type: 'login', entryType: 'login',
  strength: 70, pwLen: 20, hasTotp: false,
  created: '2025-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z',
  attachmentNames: [],
};
const NEW_CODE = {
  id: 't1', title: 'Example Co', path: '2FA/Example Co', group: ['2FA'], groupPath: '2FA',
  username: 'alice@example.org', url: '', issuer: 'Example Co', type: 'totp', entryType: 'totp',
  strength: 0, pwLen: 0, hasTotp: true,
  created: '2026-01-02T00:00:00Z', modified: '2026-01-02T00:00:00Z',
  attachmentNames: [],
};
const DATABASE = {
  id: 'v1', name: 'Personal', file: 'personal.kdbx', path: '/db/personal.kdbx',
  locked: false, readOnly: false, groups: [{ path: ['2FA'], tags: [], inheritedTags: [], position: null }],
};

async function openTotpPage(container) {
  const button = await waitFor(() => {
    const el = container.querySelector('.home-totp .home-view-all');
    if (!el) throw new Error('no 2FA link yet');
    return el;
  });
  fireEvent.click(button);
  await waitFor(() => expect(container.querySelector('.pane.totp')).toBeTruthy());
}

async function previewUri(dialog, uri = URI) {
  fireEvent.change(within(dialog).getByLabelText('Authenticator URI'), { target: { value: uri } });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
  await within(dialog).findByRole('status', { name: '2FA preview' });
}

beforeEach(() => {
  vi.clearAllMocks();
  api.buildInfo.mockResolvedValue({ version: '0.32.9', mode: 'dev', commit: 'abc12345' });
  api.getSettings.mockResolvedValue({
    systemAgent: false, idleLockMinutes: 5, materialize: false, totpLocation: null,
  });
  api.setSettings.mockResolvedValue(undefined);
  api.databaseChangedOnDisk.mockResolvedValue(false);
  api.biometricStatus.mockResolvedValue({ available: false, enrolled: false });
  api.listDatabases.mockResolvedValue([DATABASE]);
  api.listEntries.mockResolvedValue([EXISTING]);
  api.listGroups.mockResolvedValue([{ path: ['2FA'], tags: [], inheritedTags: [], position: null }]);
  api.getEntryDetail.mockResolvedValue({ notes: '', fields: [], password: '', hasTotp: false });
  api.entryCapabilities.mockResolvedValue([]);
  api.groupCapabilities.mockResolvedValue([]);
  api.getTotp.mockResolvedValue({ code: '123456', period: 30, validForSecs: 30 });
  api.parseTotpUri.mockResolvedValue(PREVIEW);
  api.decodeTotpQr.mockResolvedValue(PREVIEW);
  api.setTotpLocation.mockResolvedValue({ moved: 0, fromDatabaseId: null });
});

describe('adding a 2FA code from the 2FA page', () => {
  it('creates the code in the suggested default folder and remembers that default', async () => {
    api.addTotpEntry.mockResolvedValue({ id: 't1', entries: [EXISTING, NEW_CODE], groups: DATABASE.groups });
    const { container } = render(<App />);
    await openTotpPage(container);

    expect(container.querySelector('.totp-location')).toHaveTextContent('Default location');
    expect(container.querySelector('.totp-location')).toHaveTextContent('Personal · 2FA');

    fireEvent.click(screen.getByRole('button', { name: 'Add code' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add 2FA code' });
    expect(within(dialog).getByLabelText('Database')).toHaveValue('v1');
    expect(within(dialog).getByLabelText('Folder')).toHaveValue('2FA');
    expect(within(dialog).getByText('This is the default location for new codes.')).toBeInTheDocument();

    await previewUri(dialog);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Add code' }));

    await waitFor(() => expect(api.addTotpEntry).toHaveBeenCalledWith('v1', '2FA', URI));
    await waitFor(() => expect(api.setTotpLocation).toHaveBeenCalledWith('v1', '2FA'));
    expect(await screen.findByText('Two-factor code added')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Add 2FA code' })).toBeNull());
    expect(await screen.findByText('Example Co')).toBeInTheDocument();
    expect(await screen.findByText('123 456')).toBeInTheDocument();
  });

  it('stores a code in a custom folder without changing the default', async () => {
    api.getSettings.mockResolvedValue({
      systemAgent: false, idleLockMinutes: 5, materialize: false,
      totpLocation: { databaseId: 'v1', group: '2FA' },
    });
    api.addTotpEntry.mockResolvedValue({
      id: 't1', entries: [EXISTING, { ...NEW_CODE, group: ['Custom', 'Codes'], groupPath: 'Custom/Codes' }],
      groups: [...DATABASE.groups, { path: ['Custom', 'Codes'], tags: [], inheritedTags: [], position: null }],
    });
    const { container } = render(<App />);
    await openTotpPage(container);
    await waitFor(() => expect(container.querySelector('.totp-location')).toHaveTextContent('Personal · 2FA'));

    fireEvent.click(screen.getByRole('button', { name: 'Add code' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add 2FA code' });
    await previewUri(dialog);
    fireEvent.change(within(dialog).getByLabelText('Folder'), { target: { value: 'Custom/Codes' } });
    expect(within(dialog).getByText(/create it for this code only/)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Add code' }));

    await waitFor(() => expect(api.addTotpEntry).toHaveBeenCalledWith('v1', 'Custom/Codes', URI));
    expect(api.setTotpLocation).not.toHaveBeenCalled();
    expect(await screen.findByText('Two-factor code added')).toBeInTheDocument();
    expect(container.querySelector('.totp-location')).toHaveTextContent('Personal · 2FA');
  });

  it('scans a QR image straight into a new code', async () => {
    openDialog.mockResolvedValue('/tmp/shots/otp.png');
    api.addTotpEntry.mockResolvedValue({ id: 't1', entries: [EXISTING, NEW_CODE], groups: DATABASE.groups });
    const { container } = render(<App />);
    await openTotpPage(container);

    fireEvent.click(screen.getByRole('button', { name: 'Add code' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add 2FA code' });
    fireEvent.click(within(dialog).getByRole('button', { name: /Browse QR image/ }));
    await within(dialog).findByRole('status', { name: '2FA preview' });

    expect(openDialog).toHaveBeenCalledWith({
      multiple: false,
      directory: false,
      filters: [{ name: 'QR image', extensions: ['png', 'jpg', 'jpeg'] }],
    });
    expect(api.decodeTotpQr).toHaveBeenCalledWith('/tmp/shots/otp.png');
    expect(within(dialog).getByLabelText('Authenticator URI')).toHaveValue(URI);
    expect(within(dialog).getByText('otp.png')).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: 'Add code' }));
    await waitFor(() => expect(api.addTotpEntry).toHaveBeenCalledWith('v1', '2FA', URI));
  });
});

describe('changing the default 2FA location', () => {
  it('moves existing default codes to a new folder and refreshes the list', async () => {
    api.getSettings.mockResolvedValue({
      systemAgent: false, idleLockMinutes: 5, materialize: false,
      totpLocation: { databaseId: 'v1', group: '2FA' },
    });
    api.setTotpLocation.mockResolvedValue({ moved: 2, fromDatabaseId: 'v1' });
    api.listEntries.mockResolvedValueOnce([EXISTING]).mockResolvedValue([
      EXISTING, { ...NEW_CODE, group: ['Codes', 'TwoFactor'], groupPath: 'Codes/TwoFactor' },
    ]);
    api.listGroups.mockResolvedValueOnce(DATABASE.groups).mockResolvedValue([
      ...DATABASE.groups, { path: ['Codes', 'TwoFactor'], tags: [], inheritedTags: [], position: null },
    ]);
    const { container } = render(<App />);
    await openTotpPage(container);
    await waitFor(() => expect(container.querySelector('.totp-location')).toHaveTextContent('Personal · 2FA'));

    fireEvent.click(screen.getByRole('button', { name: 'Change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Default 2FA location' });
    expect(within(dialog).getByLabelText('Database')).toHaveValue('v1');
    fireEvent.change(within(dialog).getByLabelText('Folder'), { target: { value: 'Codes/TwoFactor' } });
    expect(within(dialog).getByText(/Existing 2FA codes in "2FA" move to "Codes\/TwoFactor"/)).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: 'Save location' }));
    await waitFor(() => expect(api.setTotpLocation).toHaveBeenCalledWith('v1', 'Codes/TwoFactor'));
    await waitFor(() => expect(api.listEntries).toHaveBeenCalledTimes(2));
    expect(await screen.findByText('Moved 2 codes to Codes/TwoFactor')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Default 2FA location' })).toBeNull());
    expect(container.querySelector('.totp-location')).toHaveTextContent('Personal · Codes/TwoFactor');
  });

  it('keeps existing codes when the default moves to another database', async () => {
    const second = {
      id: 'v2', name: 'Work', file: 'work.kdbx', path: '/db/work.kdbx',
      locked: false, readOnly: false, groups: [],
    };
    api.getSettings.mockResolvedValue({
      systemAgent: false, idleLockMinutes: 5, materialize: false,
      totpLocation: { databaseId: 'v1', group: '2FA' },
    });
    api.listDatabases.mockResolvedValue([DATABASE, second]);
    const { container } = render(<App />);
    await openTotpPage(container);
    await waitFor(() => expect(container.querySelector('.totp-location')).toHaveTextContent('Personal · 2FA'));
    await waitFor(() => expect(api.listEntries).toHaveBeenCalledWith('v1'));
    const v1Reads = api.listEntries.mock.calls.filter(([id]) => id === 'v1').length;

    fireEvent.click(screen.getByRole('button', { name: 'Change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Default 2FA location' });
    fireEvent.change(within(dialog).getByLabelText('Database'), { target: { value: 'v2' } });
    expect(within(dialog).getByText(/Codes already stored in Personal stay where they are/)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save location' }));

    await waitFor(() => expect(api.setTotpLocation).toHaveBeenCalledWith('v2', '2FA'));
    expect(api.listEntries.mock.calls.filter(([id]) => id === 'v1')).toHaveLength(v1Reads);
    expect(await screen.findByText('Default 2FA location saved')).toBeInTheDocument();
  });

  it('shows a destination error and keeps the dialog open for another try', async () => {
    api.getSettings.mockResolvedValue({
      systemAgent: false, idleLockMinutes: 5, materialize: false,
      totpLocation: { databaseId: 'v1', group: '2FA' },
    });
    api.setTotpLocation.mockRejectedValueOnce(new Error('The folder "Existing" already exists. Choose a new folder name.'));
    const { container } = render(<App />);
    await openTotpPage(container);
    await waitFor(() => expect(container.querySelector('.totp-location')).toHaveTextContent('Personal · 2FA'));

    fireEvent.click(screen.getByRole('button', { name: 'Change' }));
    const dialog = await screen.findByRole('dialog', { name: 'Default 2FA location' });
    fireEvent.change(within(dialog).getByLabelText('Folder'), { target: { value: 'Existing' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save location' }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent('already exists');
    expect(screen.getByRole('dialog', { name: 'Default 2FA location' })).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Save location' })).toBeEnabled();
  });
});
