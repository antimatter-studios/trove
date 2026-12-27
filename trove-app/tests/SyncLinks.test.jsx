import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { SyncLinks } from '../src/SyncLinks.jsx';
import { syncGraphIssues } from '../src/syncEdges.js';

const DATABASES = [
  {
    id: 'a', name: 'Personal', locked: false,
    groups: [
      { path: ['2FA'], recycleBin: false },
      { path: ['Work'], recycleBin: false },
    ],
  },
  {
    id: 'b', name: 'Homelab', locked: false,
    groups: [
      { path: ['Agents', 'Auth'], recycleBin: false },
      { path: ['Recipes'], recycleBin: false },
    ],
  },
  {
    id: 'c', name: 'Archive', locked: false,
    groups: [{ path: ['2FA'], recycleBin: false }],
  },
];

afterEach(() => cleanup());

describe('sync graph validation', () => {
  it('allows two-way links in a cycle', () => {
    const edges = [
      { id: 'e1', databaseA: 'a', databaseB: 'b', enabled: true, rules: [{ id: 'r1', groupA: '2FA', groupB: '2FA', direction: 'twoWay' }] },
      { id: 'e2', databaseA: 'b', databaseB: 'c', enabled: true, rules: [{ id: 'r2', groupA: '2FA', groupB: '2FA', direction: 'twoWay' }] },
      { id: 'e3', databaseA: 'c', databaseB: 'a', enabled: true, rules: [{ id: 'r3', groupA: '2FA', groupB: '2FA', direction: 'twoWay' }] },
    ];
    expect(syncGraphIssues(edges, DATABASES)).toEqual([]);
  });

  it('detects a cycle through one-way rules and names the path', () => {
    const edges = [
      { id: 'e1', databaseA: 'a', databaseB: 'b', enabled: true, rules: [{ id: 'r1', groupA: '2FA', groupB: 'Agents', direction: 'aToB' }] },
      { id: 'e2', databaseA: 'b', databaseB: 'c', enabled: true, rules: [{ id: 'r2', groupA: 'Agents', groupB: '2FA', direction: 'aToB' }] },
      { id: 'e3', databaseA: 'c', databaseB: 'a', enabled: true, rules: [{ id: 'r3', groupA: '2FA', groupB: '2FA', direction: 'aToB' }] },
    ];
    const issues = syncGraphIssues(edges, DATABASES);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toContain('Circular sync');
    expect(issues[0]).toContain('Personal');
  });

  it('reports basic link mistakes', () => {
    const issues = syncGraphIssues([
      { id: 'e1', databaseA: 'a', databaseB: 'a', enabled: true, rules: [] },
    ], DATABASES);
    expect(issues.some((issue) => issue.includes('cannot sync with itself'))).toBe(true);
    expect(issues.some((issue) => issue.includes('at least one folder rule'))).toBe(true);
  });

  it('ignores paused links when checking the graph', () => {
    const edges = [
      { id: 'e1', databaseA: 'a', databaseB: 'b', enabled: true, rules: [{ id: 'r1', groupA: '2FA', groupB: '2FA', direction: 'twoWay' }] },
      { id: 'e2', databaseA: 'b', databaseB: 'a', enabled: false, rules: [{ id: 'r2', groupA: 'Agents', groupB: '2FA', direction: 'aToB' }] },
    ];
    expect(syncGraphIssues(edges, DATABASES)).toEqual([]);
  });
});

describe('sync links UI', () => {
  it('creates a folder rule with its direction and saves it', async () => {
    const onSaveSettings = vi.fn().mockResolvedValue(undefined);
    render(
      <SyncLinks
        databases={DATABASES}
        settings={{ syncEdges: [] }}
        onSaveSettings={onSaveSettings}
        onSyncEdges={vi.fn()}
      />,
    );
    expect(screen.getByText(/No sync links yet/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /New sync link/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Sync link' });
    expect(within(dialog).getByLabelText('Database A')).toHaveValue('a');
    expect(within(dialog).getByLabelText('Database B')).toHaveValue('b');
    fireEvent.change(within(dialog).getByLabelText('Folder in Personal'), { target: { value: '2FA' } });
    fireEvent.change(within(dialog).getByLabelText('Folder in Homelab'), { target: { value: 'Agents/Auth' } });
    fireEvent.change(within(dialog).getByLabelText('Direction'), { target: { value: 'aToB' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save sync link' }));

    await waitFor(() => expect(onSaveSettings).toHaveBeenCalledTimes(1));
    const saved = onSaveSettings.mock.calls[0][0];
    expect(saved.syncEdges).toHaveLength(1);
    const edge = saved.syncEdges[0];
    expect(edge.databaseA).toBe('a');
    expect(edge.databaseB).toBe('b');
    expect(edge.enabled).toBe(true);
    expect(edge.autoSync).toBe(true);
    expect(edge.id).toBeTruthy();
    expect(edge.rules).toHaveLength(1);
    expect(edge.rules[0]).toMatchObject({ groupA: '2FA', groupB: 'Agents/Auth', direction: 'aToB' });
    expect(edge.rules[0].id).toBeTruthy();
  });

  it('shows an existing link, runs it, and reports what it did', async () => {
    const edge = {
      id: 'e1', databaseA: 'a', databaseB: 'b', enabled: true, autoSync: true,
      rules: [{ id: 'r1', groupA: '2FA', groupB: 'Agents/Auth', direction: 'twoWay' }],
    };
    const onSyncEdges = vi.fn().mockResolvedValue([{
      edgeId: 'e1', changedDatabases: ['b'],
      rules: [{ ruleId: 'r1', copied: 2, deleted: 1, moved: 0, conflicts: 0 }],
    }]);
    render(
      <SyncLinks
        databases={DATABASES}
        settings={{ syncEdges: [edge] }}
        onSaveSettings={vi.fn()}
        onSyncEdges={onSyncEdges}
      />,
    );
    const card = screen.getByRole('region', { name: 'Sync link Personal and Homelab' });
    expect(card).toHaveTextContent('Personal · 2FA');
    expect(card).toHaveTextContent('Homelab · Agents/Auth');
    expect(card).toHaveTextContent('Two-way');
    fireEvent.click(within(card).getByRole('button', { name: 'Sync now' }));
    await waitFor(() => expect(onSyncEdges).toHaveBeenCalledWith(['e1']));
    expect(await within(card).findByRole('status')).toHaveTextContent('Synced: 2 copied, 1 deleted');
  });

  it('shows an error returned by a sync run', async () => {
    const edge = {
      id: 'e1', databaseA: 'a', databaseB: 'b', enabled: true,
      rules: [{ id: 'r1', groupA: '2FA', groupB: '2FA', direction: 'twoWay' }],
    };
    const onSyncEdges = vi.fn().mockResolvedValue([{
      edgeId: 'e1', changedDatabases: [], rules: [], error: 'Homelab is locked',
    }]);
    render(
      <SyncLinks databases={DATABASES} settings={{ syncEdges: [edge] }} onSaveSettings={vi.fn()} onSyncEdges={onSyncEdges} />,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Sync now' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Homelab is locked');
  });

  it('warns about a circular one-way graph and deletes a link', async () => {
    const edges = [
      { id: 'e1', databaseA: 'a', databaseB: 'b', enabled: true, rules: [{ id: 'r1', groupA: '2FA', groupB: '2FA', direction: 'twoWay' }] },
      { id: 'e2', databaseA: 'b', databaseB: 'a', enabled: true, rules: [{ id: 'r2', groupA: 'Agents', groupB: '2FA', direction: 'aToB' }] },
    ];
    const onSaveSettings = vi.fn().mockResolvedValue(undefined);
    render(
      <SyncLinks databases={DATABASES} settings={{ syncEdges: edges }} onSaveSettings={onSaveSettings} onSyncEdges={vi.fn()} />,
    );
    expect(await screen.findByRole('alert')).toHaveTextContent('Circular sync');
    fireEvent.click(screen.getByRole('button', { name: 'Delete sync link Personal and Homelab' }));
    await waitFor(() => expect(onSaveSettings).toHaveBeenCalled());
    expect(onSaveSettings.mock.calls[0][0].syncEdges.map((edge) => edge.id)).toEqual(['e2']);
  });
});
