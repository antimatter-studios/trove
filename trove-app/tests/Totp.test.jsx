import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';

vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn().mockResolvedValue(() => {}) }));
vi.mock('../src/api.js', () => ({
  takeOpenedUrls: vi.fn(() => Promise.resolve([])),
  entryCapabilities: vi.fn().mockResolvedValue([]),
  getTotp: vi.fn(),
}));

import * as api from '../src/api.js';
import { Detail } from '../src/views.jsx';

const entry = { id: 'e1', group: [], title: 'Example', type: 'login', strength: 50, pwLen: 12 };

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.clearAllMocks();
});

describe('one-time codes', () => {
  it('displays the grouped code and time left, copies raw digits, and refreshes at rollover', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(58_200));
    api.getTotp
      .mockResolvedValueOnce({ code: '012345', period: 30, validForSecs: 2 })
      .mockResolvedValueOnce({ code: '07081804', period: 30, validForSecs: 30 });
    const onCopy = vi.fn();

    await act(async () => render(<Detail databaseId="v1" entry={{ ...entry, hasTotp: true }} onCopy={onCopy} />));
    expect(api.getTotp).toHaveBeenCalledWith('v1', 'e1');
    expect(screen.getByText('One-time code')).toBeInTheDocument();
    expect(screen.getByText('012 345')).toBeInTheDocument();
    expect(screen.getByRole('timer')).toHaveTextContent('2s');
    fireEvent.click(screen.getByRole('button', { name: 'Copy one-time code' }));
    expect(onCopy).toHaveBeenCalledWith('012345', 'e1:totp', 'one-time code', true);

    await act(() => vi.advanceTimersByTimeAsync(800));
    expect(screen.getByRole('timer')).toHaveTextContent('1s');
    await act(() => vi.advanceTimersByTimeAsync(1001));
    expect(api.getTotp).toHaveBeenCalledTimes(2);
    expect(screen.queryByText('012 345')).toBeNull();
    expect(screen.getByText('0708 1804')).toBeInTheDocument();
    expect(screen.getByRole('timer')).toHaveTextContent('30s');
  });

  it('shows the code when the reply lands just after a TOTP boundary', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(8_000));
    api.getTotp.mockResolvedValue({ code: '123456', period: 30, validForSecs: 20 });

    await act(async () => render(<Detail databaseId="v1" entry={{ ...entry, hasTotp: true }} />));
    expect(screen.getByText('123 456')).toBeInTheDocument();
    expect(screen.getByRole('timer')).toHaveTextContent('22s');
    expect(api.getTotp).toHaveBeenCalledTimes(1);
  });

  it('omits the field and the request when the entry has no TOTP', async () => {
    await act(async () => render(<Detail databaseId="v1" entry={{ ...entry, hasTotp: false }} />));
    expect(screen.queryByText('One-time code')).toBeNull();
    expect(api.getTotp).not.toHaveBeenCalled();
  });
});
