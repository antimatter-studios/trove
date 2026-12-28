import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';

vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }));
vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn(() => Promise.resolve(() => {})),
}));
vi.mock('../src/api.js', () => ({
  biometricStatus: vi.fn(() => Promise.resolve({ available: false, enrolled: false })),
}));

import { EntryForm, NewDatabaseModal, PrimarySetupModal, Unlock } from '../src/overlays.jsx';

afterEach(() => cleanup());

const noop = () => {};
const database = { id: 'v1', name: 'Vault', path: '/vault.kdbx', locked: true };

describe('every password field has an eye toggle', () => {
  it('EntryForm reveals and hides its password', () => {
    const { container } = render(
      <EntryForm entry={null} detail={{}} group="" onClose={noop} onSave={noop} onCreateFolder={noop} />,
    );
    const input = container.querySelector('.fld input[type="password"]');
    expect(input).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Show password' }));
    expect(input).toHaveAttribute('type', 'text');
    fireEvent.click(screen.getByRole('button', { name: 'Hide password' }));
    expect(input).toHaveAttribute('type', 'password');
  });

  it('Unlock reveals and hides its master password', () => {
    const { container } = render(
      <Unlock
        database={database} onUnlock={noop} onReady={noop} onChange={noop}
        onTouchId={noop} onRemember={noop}
      />,
    );
    const input = container.querySelector('.ul-field input');
    expect(input).toHaveAttribute('type', 'password');
    fireEvent.click(screen.getByRole('button', { name: 'Show password' }));
    expect(input).toHaveAttribute('type', 'text');
    fireEvent.click(screen.getByRole('button', { name: 'Hide password' }));
    expect(input).toHaveAttribute('type', 'password');
  });

  it('NewDatabaseModal has an eye toggle on each password field', () => {
    render(<NewDatabaseModal path="/app/new.kdbx" onCreate={noop} onClose={noop} />);
    const first = screen.getByLabelText('Master password');
    const second = screen.getByLabelText('Confirm password');
    expect(first).toHaveAttribute('type', 'password');
    expect(second).toHaveAttribute('type', 'password');
    const toggles = screen.getAllByRole('button', { name: 'Show password' });
    expect(toggles).toHaveLength(2);
    fireEvent.click(toggles[0]);
    expect(first).toHaveAttribute('type', 'text');
    expect(second).toHaveAttribute('type', 'password');
    fireEvent.click(toggles[1]);
    expect(second).toHaveAttribute('type', 'text');
    expect(screen.getAllByRole('button', { name: 'Hide password' })).toHaveLength(2);
  });

  it('PrimarySetupModal has an eye toggle on each password field and no dismiss action', () => {
    render(<PrimarySetupModal path="/app/Trove.kdbx" onCreate={noop} />);
    const first = screen.getByLabelText('Master password for the built-in database');
    const second = screen.getByLabelText('Confirm password');
    const toggles = screen.getAllByRole('button', { name: 'Show password' });
    expect(toggles).toHaveLength(2);
    fireEvent.click(toggles[0]);
    expect(first).toHaveAttribute('type', 'text');
    expect(second).toHaveAttribute('type', 'password');
    expect(screen.queryByRole('button', { name: 'Later' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Close' })).toBeNull();
  });
});
