// Trove — the ONE module that talks to the Tauri backend.
// Every other frontend module imports from here; this is what vitest mocks.
// One thin async wrapper per Tauri command in the contract. Argument keys are
// camelCase exactly as the backend's serialized (serde rename_all = camelCase)
// names — Tauri maps them onto the snake_case Rust parameters.
import { invoke } from '@tauri-apps/api/core';

// The design's views read `e.type` (icon lookup). The backend DTO carries
// `entryType`. Normalise here so every consumer keeps reading `e.type` while the
// raw `entryType` stays available too. No secrets live on the list DTO.
function normEntry(e) {
  return { ...e, type: e.entryType };
}
function normEntries(list) {
  return (list || []).map(normEntry);
}

/* ---- Database lifecycle ---- */

// primary_database_status() -> { path, exists }
export function primaryDatabaseStatus() {
  return invoke('primary_database_status');
}

// list_databases() -> Vec<DatabaseDto>  { id, name, file, path, locked, autoOpen, primary }
export function listDatabases() {
  return invoke('list_databases');
}

// set_database_auto_open(id, enabled) -> DatabaseDto
export function setDatabaseAutoOpen(id, enabled) {
  return invoke('set_database_auto_open', { id, enabled });
}

// run_sync_edges(edgeIds) -> [{ edgeId, changedDatabases, rules, error? }]
export function runSyncEdges(edgeIds) {
  return invoke('run_sync_edges', { edgeIds });
}

// auto_open_databases() -> [{ id, entries }] | null
// One biometric challenge opens every database authorized for auto-open.
export function autoOpenDatabases() {
  return invoke('auto_open_databases').then((result) => (
    result ? result.map((item) => ({ ...item, entries: normEntries(item.entries) })) : result
  ));
}

// register_database(path) -> DatabaseDto  (adds an existing .kdbx as locked; idempotent)
export function registerDatabase(path) {
  return invoke('register_database', { path });
}

// URLs the OS delivered to the app (.kdbx opened from Files / share sheet).
// Drains the queue: each URL is handled exactly once.
export function takeOpenedUrls() {
  return invoke('take_opened_urls');
}

// create_database(path, password) -> DatabaseDto  (new .kdbx, registered unlocked)
export function createDatabase(path, password) {
  return invoke('create_database', { path, password });
}

// unlock_database(id, password) -> Vec<EntryDto>  (wrong password rejects)
export function unlockDatabase(id, password) {
  return invoke('unlock_database', { id, password }).then(normEntries);
}

// lock_database(id) -> ()
// lock_database(id, retractKeys) -> ()
// retractKeys=false leaves forwarded keys in the OS agent — used by the idle
// timer, which should blank the window without revoking credentials.
export function lockDatabase(id, retractKeys = true) {
  return invoke('lock_database', { id, retractKeys });
}

export function saveDatabase(id) {
  return invoke('save_database', { id });
}

export function removeDatabase(id) {
  return invoke('remove_database', { id });
}

// list_entries(id) -> Vec<EntryDto>  (re-read an already-unlocked database)
export function listEntries(id) {
  return invoke('list_entries', { id }).then(normEntries);
}

export function listGroups(id) {
  return invoke('list_groups', { id });
}

export function createGroup(id, path) {
  return invoke('create_group', { id, path });
}

export function setGroupTags(id, path, tags) {
  return invoke('set_group_tags', { id, path, tags });
}

// delete_group(id, path) -> { entries, groups, recycled }  (whole subtree)
export function deleteGroup(id, path) {
  return invoke('delete_group', { id, path }).then((res) => ({
    entries: normEntries(res.entries),
    groups: res.groups || [],
    recycled: res.recycled,
  }));
}

// drop_entry(id, entryId, group, copy) -> { entries, groups, id }
// Move an entry into `group` ("" is the root), or copy it; `id` is where it
// landed — the copy's id when copying.
export function dropEntry(id, entryId, group, copy) {
  return invoke('drop_entry', { id, entryId, group, copy }).then((res) => ({
    id: res.id,
    entries: normEntries(res.entries),
    groups: res.groups || [],
  }));
}

// drop_group(id, source, parent, copy, order) -> { entries, groups }
// Move (or copy) folder `source` into `parent`, then store `order` — the
// parent's child names, first to last — as the order they are shown in.
export function dropGroup(id, source, parent, copy, order) {
  return invoke('drop_group', { id, source, parent, copy, order }).then((res) => ({
    entries: normEntries(res.entries),
    groups: res.groups || [],
  }));
}

/* ---- Reading one entry (secrets, on demand) ---- */

// get_field(id, entryId, field) -> Option<String>
export function getField(id, entryId, field) {
  return invoke('get_field', { id, entryId, field });
}

// get_entry_detail(id, entryId) -> { notes, fields: [{k,v}], password, hasTotp }
export function getEntryDetail(id, entryId) {
  return invoke('get_entry_detail', { id, entryId });
}

export function getTotp(id, entryId) {
  return invoke('get_totp', { id, entryId });
}

export const getEntryRevisions = (id, entryId) => invoke('get_entry_revisions', { id, entryId });
export const listRevisionEntries = (id) => invoke('list_revision_entries', { id });
export const applyEntryRevision = (id, sourceId, entryId, index, sourceToken, targetToken) =>
  invoke('apply_entry_revision', { id, sourceId, entryId, index, sourceToken, targetToken });

export function setCustomAttribute(id, entryId, oldName, name, value) {
  return invoke('set_custom_attribute', { id, entryId, oldName: oldName || null, name, value });
}

export function removeCustomAttribute(id, entryId, name) {
  return invoke('remove_custom_attribute', { id, entryId, name });
}

export const decodeTotpQr = (path) => invoke('decode_totp_qr', { path });
export const parseTotpUri = (uri) => invoke('parse_totp_uri', { uri });
export const setEntryTotp = (id, entryId, uri) =>
  invoke('set_entry_totp', { id, entryId, uri });
// Create a standalone authenticator entry in `group` of database `id`.
export const addTotpEntry = (id, group, uri) =>
  invoke('add_totp_entry', { id, group, uri });
// Change the default 2FA folder; same-database changes move existing codes.
export const setTotpLocation = (databaseId, group) =>
  invoke('set_totp_location', { databaseId, group });

/* ---- Mutations (backend saves, then returns the fresh list) ---- */

// save_entry(id, input) -> { entries: Vec<EntryDto>, id }
// input = { entryId, path, username, password, url, notes, entryType }
export function saveEntry(id, input) {
  return invoke('save_entry', { id, input }).then((res) => ({
    id: res.id,
    entries: normEntries(res.entries),
    groups: res.groups || [],
  }));
}

// delete_entry(id, entryId) -> Vec<EntryDto>  (moves to recycle bin)
export function deleteEntry(id, entryId) {
  return invoke('delete_entry', { id, entryId }).then(normEntries);
}

// set_favorite(id, entryId, fav) -> Vec<EntryDto>
export function setFavorite(id, entryId, fav) {
  return invoke('set_favorite', { id, entryId, fav }).then(normEntries);
}

/* ---- App settings ---- */

// get_settings() -> Settings
// { systemAgent, systemAgentLifetime, systemAgentConfirm, materialize }
export function getSettings() {
  return invoke('get_settings');
}

// set_settings(settings) -> ()  (takes effect on the next unlock)
export function setSettings(settings) {
  return invoke('set_settings', { settings });
}

// Read and persist KDBX metadata plus Trove's shared database UUID.
export const getDatabaseMetadata = (id) => invoke('get_database_metadata', { id });
export const setDatabaseMetadata = (id, metadata) =>
  invoke('set_database_metadata', { id, metadata });

// set_agent_key(id, entryId, enabled) -> Vec<EntryDto>
// Picks whether this entry's SSH key is added to the system agent on unlock.
// policy = { lifetime: number|null, confirm: bool, removeOnClose: bool }
// lifetime null (or 0) means "use the app default" — the same thing
// UseLifetimeConstraintWhenAdding=false means in the file.
export function setAgentKey(id, entryId, enabled, policy = {}) {
  const { lifetime = null, confirm = false, removeOnClose = true } = policy;
  return invoke('set_agent_key', { id, entryId, enabled, lifetime, confirm, removeOnClose })
    .then(normEntries);
}

/* ---- Build identity ---- */

// build_info() -> { version, buildNumber, mode, commit }
export function buildInfo() {
  return invoke('build_info');
}

/* ---- external changes ---- */

// database_changed_on_disk(id) -> bool
// True when something else wrote the file since this window read it: the CLI,
// KeePassXC, or the same database synced from another Mac.
export const databaseChangedOnDisk = (id) =>
  invoke('database_changed_on_disk', { id }).catch(() => false);

// reload_database(id) -> entries
export const reloadDatabase = (id) => invoke('reload_database', { id }).then(normEntries);
/* ---- Biometric unlock (macOS Touch ID, iOS Face ID / Touch ID) ---- */

// biometric_status(id) -> { available, enrolled }
// Asked when the unlock screen draws rather than cached: biometry disappears
// when the lid is shut on a clamshell setup or after too many failed attempts,
// and the stored password can be removed from Keychain Access or the CLI.
export const biometricStatus = (id) =>
  invoke('biometric_status', { id }).catch(() => ({ available: false, enrolled: false }));

// biometric_unlock(id) -> entries | null
// `null` means the prompt was cancelled or nothing is stored — ordinary
// outcomes that leave the password field waiting, not errors to shout about.
export const biometricUnlock = (id) =>
  invoke('biometric_unlock', { id }).then((list) => (list ? normEntries(list) : null));

// biometric_enroll(id, password) — proves the password opens the database first.
export const biometricEnroll = (id, password) => invoke('biometric_enroll', { id, password });

// biometric_forget(id) -> bool (false when there was nothing stored)
export const biometricForget = (id) => invoke('biometric_forget', { id });

/* ---- attachments ---- */

// list_attachments(id, entryId) -> [{ name, size, isText, target, mode, ttl, allowDiskBacked }]
export const listAttachments = (id, entryId) => invoke('list_attachments', { id, entryId });

// read_attachment(id, entryId, name) -> string (rejects for binary content)
export const readAttachment = (id, entryId, name) => invoke('read_attachment', { id, entryId, name });

// read_attachment_image(id, entryId, name) -> { mime, base64 }. Images only:
// the backend decides from the magic number, and refuses anything it cannot
// draw rather than handing the webview bytes to guess at.
export const readAttachmentImage = (id, entryId, name) =>
  invoke('read_attachment_image', { id, entryId, name });

// save_attachment(id, entryId, name, content) -> the refreshed attachment list
export const saveAttachment = (id, entryId, name, content) =>
  invoke('save_attachment', { id, entryId, name, content });

// attach_file(id, entryId, path, name?) -> refreshed list. Bytes are read from
// disk verbatim — unlike saveAttachment, which carries text.
export const attachFile = (id, entryId, path, name) =>
  invoke('attach_file', { id, entryId, path, name: name || null });

export const deleteAttachment = (id, entryId, name) =>
  invoke('delete_attachment', { id, entryId, name });

export const renameAttachment = (id, entryId, oldName, newName) =>
  invoke('rename_attachment', { id, entryId, oldName, newName });

// An empty target clears every setting: "write this nowhere" is the absence of
// a target, not a blank one.
export const setAttachmentMaterialize = (id, entryId, name, m) =>
  invoke('set_attachment_materialize', {
    id, entryId, name,
    settings: {
      target: m.target || '',
      mode: m.mode || '',
      ttl: m.ttl || '',
      allowDiskBacked: !!m.allowDiskBacked,
      useDir: !!m.useDir,
    },
  });

/* ---- Capability settings documents ---- */
// EnvAgent.settings, Materialize.settings, GpgAgent.settings on an entry, and
// a group's (or, with group '', the database's) defaults. Each returns the
// fresh state so the panel never has to guess what was written.

// entry_capabilities(id, entryId) -> Vec<CapabilityDto>
//   { capability, on, legacy, items: [{ key, own, effective: { k: { value, from } } }],
//     fields, attachments }
export const entryCapabilities = (id, entryId) =>
  invoke('entry_capabilities', { id, entryId });

// Add or replace one item; blank values are dropped so they inherit.
export const setCapabilityItem = (id, entryId, capability, attrs) =>
  invoke('set_capability_item', { id, entryId, capability, attrs });

export const removeCapabilityItem = (id, entryId, capability, key) =>
  invoke('remove_capability_item', { id, entryId, capability, key });

// on: create an empty document (the capability is on, with nothing in it yet);
// off: delete it.
export const setCapabilityOn = (id, entryId, capability, on) =>
  invoke('set_capability_on', { id, entryId, capability, on });

// group_capabilities(id, group) -> Vec<{ capability, defaults, allowed }>
export const groupCapabilities = (id, group) =>
  invoke('group_capabilities', { id, group });

// An empty value clears the default, so it is inherited again.
export const setGroupDefault = (id, group, capability, name, value) =>
  invoke('set_group_default', { id, group, capability, name, value });
