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
  getDatabaseMetadata: vi.fn(() => Promise.resolve({ troveUuid: null })),
  getField: vi.fn(),
  getEntryDetail: vi.fn(),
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
  getTotp: vi.fn(),
  decodeTotpQr: vi.fn(),
  parseTotpUri: vi.fn(),
  setEntryTotp: vi.fn(),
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
const ENTRY = {
  id: 'e1', title: 'Example', path: 'Example', group: [], groupPath: '',
  username: 'alice', url: '', type: 'login', entryType: 'login',
  strength: 70, pwLen: 20, hasTotp: false,
  created: '2025-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z',
  attachmentNames: [],
};
const DATABASE = { id: 'v1', name: 'Personal', file: 'personal.kdbx', path: '/db/personal.kdbx', locked: false };
const DETAIL = { notes: '', fields: [], password: 'secret', hasTotp: false };

async function openDatabase(c) {
  const card = await waitFor(() => {
    const el = c.querySelector('.home-db-card');
    if (!el) throw new Error('no home database card yet');
    return el;
  });
  fireEvent.click(card.querySelector('.home-db-action'));
}

async function mountApp() {
  const { container } = render(<App />);
  await openDatabase(container);
  await screen.findByRole('button', { name: 'Add 2FA' });
}

beforeEach(() => {
  vi.clearAllMocks();
  api.buildInfo.mockResolvedValue({ version: '0.28.1', mode: 'dev', commit: 'abc12345' });
  api.getSettings.mockResolvedValue({ systemAgent: false, idleLockMinutes: 5, materialize: false });
  api.setSettings.mockResolvedValue(undefined);
  api.databaseChangedOnDisk.mockResolvedValue(false);
  api.biometricStatus.mockResolvedValue({ available: false, enrolled: false });
  api.listDatabases.mockResolvedValue([DATABASE]);
  api.listEntries.mockResolvedValue([ENTRY]);
  api.listGroups.mockResolvedValue([]);
  api.getEntryDetail.mockResolvedValue(DETAIL);
  api.getField.mockResolvedValue(DETAIL.password);
  api.entryCapabilities.mockResolvedValue([]);
});

describe('Add 2FA import', () => {
  it('previews a pasted URI, reports invalid input, then saves and shows the live code', async () => {
    api.parseTotpUri.mockRejectedValueOnce(new Error('Expected an otpauth://totp/ URI'));
    api.parseTotpUri.mockResolvedValueOnce(PREVIEW);
    api.setEntryTotp.mockResolvedValue(undefined);
    api.listEntries.mockResolvedValueOnce([ENTRY]);
    api.listEntries.mockResolvedValueOnce([{ ...ENTRY, hasTotp: true, modified: '2026-01-02T00:00:00Z' }]);
    api.getEntryDetail.mockResolvedValueOnce(DETAIL);
    api.getEntryDetail.mockResolvedValueOnce({ ...DETAIL, hasTotp: true });
    api.getTotp.mockResolvedValue({ code: '123456', period: 30, validForSecs: 30 });

    await mountApp();
    fireEvent.click(screen.getByRole('button', { name: 'Add 2FA' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add 2FA' });
    const input = within(dialog).getByLabelText('Authenticator URI');

    fireEvent.change(input, { target: { value: 'not a uri' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Expected an otpauth://totp/ URI');

    fireEvent.change(input, { target: { value: URI } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    const preview = await within(dialog).findByRole('status', { name: '2FA preview' });
    expect(preview).toHaveTextContent('Example Co');
    expect(preview).toHaveTextContent('alice@example.org');
    expect(preview).toHaveTextContent('6 digits · 30s · SHA1');

    fireEvent.click(within(dialog).getByRole('button', { name: 'Add 2FA' }));
    await waitFor(() => expect(api.setEntryTotp).toHaveBeenCalledWith('v1', 'e1', URI));
    expect(await screen.findByText('Two-factor authentication added')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Add 2FA' })).toBeNull());
    expect(api.listEntries).toHaveBeenCalledTimes(2);
    expect(await screen.findByText('One-time code')).toBeInTheDocument();
    expect(await screen.findByText('123 456')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add 2FA' })).toBeNull();
  });

  it('browses for a PNG/JPEG QR image, previews it, and surfaces save errors', async () => {
    openDialog.mockResolvedValue('/tmp/shots/otp.png');
    api.decodeTotpQr.mockResolvedValue(PREVIEW);
    api.setEntryTotp.mockRejectedValue(new Error('database is read only'));

    const { container } = render(<App />);
    await openDatabase(container);
    fireEvent.click(await screen.findByRole('button', { name: 'Add 2FA' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add 2FA' });
    fireEvent.click(within(dialog).getByRole('button', { name: /Browse QR image/ }));

    await waitFor(() => expect(openDialog).toHaveBeenCalledWith({
      multiple: false,
      directory: false,
      filters: [{ name: 'QR image', extensions: ['png', 'jpg', 'jpeg'] }],
    }));
    expect(api.decodeTotpQr).toHaveBeenCalledWith('/tmp/shots/otp.png');
    const preview = await within(dialog).findByRole('status', { name: '2FA preview' });
    expect(preview).toHaveTextContent('Example Co');
    expect(preview).toHaveTextContent('alice@example.org');
    expect(preview).toHaveTextContent('6 digits · 30s · SHA1');
    expect(within(dialog).getByText('otp.png')).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Authenticator URI')).toHaveValue(URI);

    fireEvent.click(within(dialog).getByRole('button', { name: 'Add 2FA' }));
    await waitFor(() => expect(api.setEntryTotp).toHaveBeenCalledWith('v1', 'e1', URI));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('database is read only');
    expect(screen.getByRole('dialog', { name: 'Add 2FA' })).toBeInTheDocument();
  });

  it('shows decode errors from a QR image without offering a preview', async () => {
    openDialog.mockResolvedValue('/tmp/shots/blank.png');
    api.decodeTotpQr.mockRejectedValue(new Error('No QR code found in the image'));

    const { container } = render(<App />);
    await openDatabase(container);
    fireEvent.click(await screen.findByRole('button', { name: 'Add 2FA' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add 2FA' });
    fireEvent.click(within(dialog).getByRole('button', { name: /Browse QR image/ }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent('No QR code found in the image');
    expect(within(dialog).queryByRole('status', { name: '2FA preview' })).toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Add 2FA' })).toBeDisabled();
  });
});
