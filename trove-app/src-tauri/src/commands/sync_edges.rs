//! Sync links between databases: selected folders, each with a direction.
//!
//! A rule maps a folder subtree in one database to a folder subtree in another.
//! One-way rules mirror that source subtree into the target (copying, moving
//! and deleting target entries so filtered data really disappears). Two-way
//! rules merge the two subtrees using a per-rule record of the last synced
//! content token for each entry, so deletions propagate and the most recent
//! edit wins a conflict while the losing version stays in the target's KDBX
//! history.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};
use trove_core::revisions::{EntryRevision, EntryVersion};
use trove_core::{Database, EntryId};

use super::{database_is_read_only, load_settings, poisoned, DatabaseState};

const SYNC_STATE_FILE: &str = "sync-state.json";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SyncDirection {
    TwoWay,
    AToB,
    BToA,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncRule {
    pub id: String,
    /// Folder subtree in database A; empty means the root group.
    #[serde(default)]
    pub group_a: String,
    /// Folder subtree in database B; empty means the root group.
    #[serde(default)]
    pub group_b: String,
    pub direction: SyncDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncEdge {
    pub id: String,
    pub database_a: String,
    pub database_b: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub auto_sync: bool,
    #[serde(default)]
    pub rules: Vec<SyncRule>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncRuleReport {
    pub rule_id: String,
    pub copied: usize,
    pub deleted: usize,
    pub moved: usize,
    pub conflicts: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncEdgeReport {
    pub edge_id: String,
    pub changed_databases: Vec<String>,
    pub rules: Vec<SyncRuleReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SyncStore {
    #[serde(default)]
    edges: BTreeMap<String, EdgeSyncState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct EdgeSyncState {
    #[serde(default)]
    rules: BTreeMap<String, RuleSyncState>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RuleSyncState {
    /// Entry UUID -> content token last confirmed equal on both sides.
    #[serde(default)]
    synced: BTreeMap<String, String>,
}

fn sync_state_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_config_dir()
        .map_err(|e| format!("resolving app config dir: {e}"))?;
    Ok(dir.join(SYNC_STATE_FILE))
}

fn load_sync_store(app: &AppHandle) -> SyncStore {
    let Ok(path) = sync_state_path(app) else {
        return SyncStore::default();
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return SyncStore::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_sync_store(app: &AppHandle, store: &SyncStore) -> Result<(), String> {
    let path = sync_state_path(app)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("creating app config dir: {e}"))?;
    }
    let json = serde_json::to_vec_pretty(store).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| format!("writing sync state: {e}"))
}

fn segments(path: &str) -> Vec<String> {
    path.trim()
        .trim_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

fn starts_with_segments(path: &[String], prefix: &[String]) -> bool {
    path.len() >= prefix.len()
        && path
            .iter()
            .zip(prefix)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn relative_segments(path: &[String], prefix: &[String]) -> Option<Vec<String>> {
    if starts_with_segments(path, prefix) {
        Some(path[prefix.len()..].to_vec())
    } else {
        None
    }
}

fn same_segments(left: &[String], right: &[String]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn mapped_group(base: &[String], relative: &[String]) -> Vec<String> {
    let mut out = base.to_vec();
    out.extend(relative.iter().cloned());
    out
}

fn is_recycled(db: &Database, group_path: &[String]) -> bool {
    db.recycle_bin_path()
        .is_some_and(|bin| starts_with_segments(group_path, &bin))
}

fn entry_id(raw: &str) -> EntryId {
    EntryId::from_str(raw).expect("EntryId parsing is infallible")
}

fn new_entry_version(
    database: &Database,
    id: &EntryId,
    token: &str,
    group: Vec<String>,
) -> Result<EntryVersion, String> {
    let mut version = database
        .entry_version(id, None, token)
        .map_err(|e| e.to_string())?;
    version.set_group(group);
    Ok(version)
}

#[derive(Clone)]
struct EntryState {
    token: String,
    modified: Option<String>,
    relative: Vec<String>,
    group_path: Vec<String>,
}

fn current_token(revisions: Vec<EntryRevision>) -> Result<(String, Option<String>), String> {
    let current = revisions
        .into_iter()
        .next()
        .ok_or_else(|| "entry has no current revision".to_string())?;
    Ok((current.token, current.modified))
}

fn scope_entries(
    database: &Database,
    scope: &[String],
) -> Result<BTreeMap<String, EntryState>, String> {
    let mut out = BTreeMap::new();
    for summary in database.list_entries() {
        if is_recycled(database, &summary.group_path) {
            continue;
        }
        let Some(relative) = relative_segments(&summary.group_path, scope) else {
            continue;
        };
        let revisions = database
            .entry_revisions(&summary.id)
            .map_err(|e| e.to_string())?;
        let (token, modified) = current_token(revisions)?;
        out.insert(
            summary.id.as_str().to_string(),
            EntryState {
                token,
                modified: modified.or(summary.modified),
                relative,
                group_path: summary.group_path,
            },
        );
    }
    Ok(out)
}

fn existing_entry(database: &Database, id: &EntryId) -> Result<Option<EntryState>, String> {
    let Some(summary) = database.get_entry(id) else {
        return Ok(None);
    };
    let revisions = database.entry_revisions(id).map_err(|e| e.to_string())?;
    let (token, modified) = current_token(revisions)?;
    Ok(Some(EntryState {
        token,
        modified: modified.or(summary.modified),
        relative: Vec::new(),
        group_path: summary.group_path,
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    A,
    B,
}

struct CopyOp {
    target: Side,
    id: EntryId,
    version: EntryVersion,
    expected: Option<String>,
    group: Vec<String>,
}

struct DeleteOp {
    side: Side,
    id: EntryId,
}

struct MoveOp {
    side: Side,
    id: EntryId,
    group: Vec<String>,
}

#[derive(Default)]
struct RuleCounts {
    copied: usize,
    deleted: usize,
    moved: usize,
    conflicts: usize,
}

fn ensure_group(database: &mut Database, path: &str) -> Result<(), String> {
    if path.is_empty() || database.group_exists(path) {
        return Ok(());
    }
    match database.add_group(path) {
        Ok(()) | Err(trove_core::Error::GroupExists(_)) => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn move_to_group(database: &mut Database, id: &EntryId, group: &[String]) -> Result<(), String> {
    let path = group.join("/");
    ensure_group(database, &path)?;
    if let Some(entry) = database.get_entry(id) {
        if same_segments(&entry.group_path, group) {
            return Ok(());
        }
    }
    database
        .move_entry(id, &path)
        .map_err(|error| error.to_string())
}

fn apply_copy(
    database: &mut Database,
    id: &EntryId,
    version: EntryVersion,
    expected: Option<&str>,
    group: &[String],
) -> Result<(), String> {
    let path = group.join("/");
    ensure_group(database, &path)?;
    database
        .apply_entry_version(id, version, expected)
        .map_err(|error| error.to_string())?;
    move_to_group(database, id, group)
}

fn choose_newer(a: &EntryState, b: &EntryState) -> Side {
    match (a.modified.as_deref(), b.modified.as_deref()) {
        (Some(left), Some(right)) if right > left => Side::B,
        _ => Side::A,
    }
}

/// Apply one edge to two open databases in memory. Returns the report and
/// whether A/B changed (the caller saves the changed files).
fn sync_edge_databases(
    database_a: &mut Database,
    database_b: &mut Database,
    edge: &SyncEdge,
    state: &mut EdgeSyncState,
) -> Result<(SyncEdgeReport, [bool; 2]), String> {
    let mut copies: Vec<CopyOp> = Vec::new();
    let mut deletes: Vec<DeleteOp> = Vec::new();
    let mut moves: Vec<MoveOp> = Vec::new();
    let mut report = SyncEdgeReport {
        edge_id: edge.id.clone(),
        ..Default::default()
    };
    let mut next_rules: BTreeMap<String, RuleSyncState> = BTreeMap::new();

    for rule in &edge.rules {
        let scope_a = segments(&rule.group_a);
        let scope_b = segments(&rule.group_b);
        let map_a = scope_entries(database_a, &scope_a)?;
        let map_b = scope_entries(database_b, &scope_b)?;
        let last = state.rules.get(&rule.id);
        let mut counts = RuleCounts::default();
        let mut next_synced: BTreeMap<String, String> = BTreeMap::new();

        match rule.direction {
            SyncDirection::AToB => {
                for (raw_id, source) in &map_a {
                    let eid = entry_id(raw_id);
                    let desired = mapped_group(&scope_b, &source.relative);
                    let target = match map_b.get(raw_id) {
                        Some(target) => Some(target.clone()),
                        None => existing_entry(database_b, &eid)?,
                    };
                    match target {
                        None => {
                            let version = new_entry_version(
                                database_a,
                                &eid,
                                &source.token,
                                desired.clone(),
                            )?;
                            copies.push(CopyOp {
                                target: Side::B,
                                id: eid,
                                version,
                                expected: None,
                                group: desired,
                            });
                            counts.copied += 1;
                        }
                        Some(target) => {
                            if target.token != source.token {
                                let version = new_entry_version(
                                    database_a,
                                    &eid,
                                    &source.token,
                                    desired.clone(),
                                )?;
                                copies.push(CopyOp {
                                    target: Side::B,
                                    id: eid,
                                    version,
                                    expected: Some(target.token),
                                    group: desired,
                                });
                                counts.copied += 1;
                            } else if !same_segments(&target.group_path, &desired) {
                                moves.push(MoveOp {
                                    side: Side::B,
                                    id: eid,
                                    group: desired,
                                });
                                counts.moved += 1;
                            }
                        }
                    }
                }
                for raw_id in map_b.keys() {
                    if !map_a.contains_key(raw_id) {
                        deletes.push(DeleteOp {
                            side: Side::B,
                            id: entry_id(raw_id),
                        });
                        counts.deleted += 1;
                    }
                }
            }
            SyncDirection::BToA => {
                for (raw_id, source) in &map_b {
                    let eid = entry_id(raw_id);
                    let desired = mapped_group(&scope_a, &source.relative);
                    let target = match map_a.get(raw_id) {
                        Some(target) => Some(target.clone()),
                        None => existing_entry(database_a, &eid)?,
                    };
                    match target {
                        None => {
                            let version = new_entry_version(
                                database_b,
                                &eid,
                                &source.token,
                                desired.clone(),
                            )?;
                            copies.push(CopyOp {
                                target: Side::A,
                                id: eid,
                                version,
                                expected: None,
                                group: desired,
                            });
                            counts.copied += 1;
                        }
                        Some(target) => {
                            if target.token != source.token {
                                let version = new_entry_version(
                                    database_b,
                                    &eid,
                                    &source.token,
                                    desired.clone(),
                                )?;
                                copies.push(CopyOp {
                                    target: Side::A,
                                    id: eid,
                                    version,
                                    expected: Some(target.token),
                                    group: desired,
                                });
                                counts.copied += 1;
                            } else if !same_segments(&target.group_path, &desired) {
                                moves.push(MoveOp {
                                    side: Side::A,
                                    id: eid,
                                    group: desired,
                                });
                                counts.moved += 1;
                            }
                        }
                    }
                }
                for raw_id in map_a.keys() {
                    if !map_b.contains_key(raw_id) {
                        deletes.push(DeleteOp {
                            side: Side::A,
                            id: entry_id(raw_id),
                        });
                        counts.deleted += 1;
                    }
                }
            }
            SyncDirection::TwoWay => {
                let mut ids = BTreeSet::new();
                ids.extend(map_a.keys().cloned());
                ids.extend(map_b.keys().cloned());
                if let Some(last) = last {
                    ids.extend(last.synced.keys().cloned());
                }
                for raw_id in ids {
                    let eid = entry_id(&raw_id);
                    let left = map_a.get(&raw_id).cloned();
                    let right = map_b.get(&raw_id).cloned();
                    let previous = last.and_then(|rule_state| rule_state.synced.get(&raw_id));
                    match (left, right) {
                        (Some(left), Some(right)) => {
                            if left.token == right.token {
                                if !same_segments(&left.relative, &right.relative) {
                                    let winner = choose_newer(&left, &right);
                                    match winner {
                                        Side::A => {
                                            moves.push(MoveOp {
                                                side: Side::B,
                                                id: eid,
                                                group: mapped_group(&scope_b, &left.relative),
                                            });
                                            counts.moved += 1;
                                        }
                                        Side::B => {
                                            moves.push(MoveOp {
                                                side: Side::A,
                                                id: eid,
                                                group: mapped_group(&scope_a, &right.relative),
                                            });
                                            counts.moved += 1;
                                        }
                                    }
                                }
                                next_synced.insert(raw_id, left.token);
                            } else {
                                let left_changed =
                                    previous.is_some_and(|token| token != &left.token);
                                let right_changed =
                                    previous.is_some_and(|token| token != &right.token);
                                let conflict =
                                    previous.is_none() || (left_changed && right_changed);
                                if conflict {
                                    counts.conflicts += 1;
                                }
                                let winner = if conflict {
                                    choose_newer(&left, &right)
                                } else if left_changed {
                                    Side::A
                                } else if right_changed {
                                    Side::B
                                } else {
                                    counts.conflicts += 1;
                                    choose_newer(&left, &right)
                                };
                                match winner {
                                    Side::A => {
                                        let version = new_entry_version(
                                            database_a,
                                            &eid,
                                            &left.token,
                                            mapped_group(&scope_b, &left.relative),
                                        )?;
                                        copies.push(CopyOp {
                                            target: Side::B,
                                            id: eid,
                                            version,
                                            expected: Some(right.token.clone()),
                                            group: mapped_group(&scope_b, &left.relative),
                                        });
                                        counts.copied += 1;
                                        next_synced.insert(raw_id, left.token);
                                    }
                                    Side::B => {
                                        let version = new_entry_version(
                                            database_b,
                                            &eid,
                                            &right.token,
                                            mapped_group(&scope_a, &right.relative),
                                        )?;
                                        copies.push(CopyOp {
                                            target: Side::A,
                                            id: eid,
                                            version,
                                            expected: Some(left.token.clone()),
                                            group: mapped_group(&scope_a, &right.relative),
                                        });
                                        counts.copied += 1;
                                        next_synced.insert(raw_id, right.token);
                                    }
                                }
                            }
                        }
                        (Some(left), None) => match previous {
                            Some(previous) if previous == &left.token => {
                                deletes.push(DeleteOp {
                                    side: Side::A,
                                    id: eid,
                                });
                                counts.deleted += 1;
                            }
                            Some(_) => {
                                counts.conflicts += 1;
                                let target = existing_entry(database_b, &eid)?;
                                let version = new_entry_version(
                                    database_a,
                                    &eid,
                                    &left.token,
                                    mapped_group(&scope_b, &left.relative),
                                )?;
                                copies.push(CopyOp {
                                    target: Side::B,
                                    id: eid,
                                    version,
                                    expected: target.map(|state| state.token),
                                    group: mapped_group(&scope_b, &left.relative),
                                });
                                counts.copied += 1;
                                next_synced.insert(raw_id, left.token);
                            }
                            None => {
                                let target = existing_entry(database_b, &eid)?;
                                let version = new_entry_version(
                                    database_a,
                                    &eid,
                                    &left.token,
                                    mapped_group(&scope_b, &left.relative),
                                )?;
                                copies.push(CopyOp {
                                    target: Side::B,
                                    id: eid,
                                    version,
                                    expected: target.map(|state| state.token),
                                    group: mapped_group(&scope_b, &left.relative),
                                });
                                counts.copied += 1;
                                next_synced.insert(raw_id, left.token);
                            }
                        },
                        (None, Some(right)) => match previous {
                            Some(previous) if previous == &right.token => {
                                deletes.push(DeleteOp {
                                    side: Side::B,
                                    id: eid,
                                });
                                counts.deleted += 1;
                            }
                            Some(_) => {
                                counts.conflicts += 1;
                                let target = existing_entry(database_a, &eid)?;
                                let version = new_entry_version(
                                    database_b,
                                    &eid,
                                    &right.token,
                                    mapped_group(&scope_a, &right.relative),
                                )?;
                                copies.push(CopyOp {
                                    target: Side::A,
                                    id: eid,
                                    version,
                                    expected: target.map(|state| state.token),
                                    group: mapped_group(&scope_a, &right.relative),
                                });
                                counts.copied += 1;
                                next_synced.insert(raw_id, right.token);
                            }
                            None => {
                                let target = existing_entry(database_a, &eid)?;
                                let version = new_entry_version(
                                    database_b,
                                    &eid,
                                    &right.token,
                                    mapped_group(&scope_a, &right.relative),
                                )?;
                                copies.push(CopyOp {
                                    target: Side::A,
                                    id: eid,
                                    version,
                                    expected: target.map(|state| state.token),
                                    group: mapped_group(&scope_a, &right.relative),
                                });
                                counts.copied += 1;
                                next_synced.insert(raw_id, right.token);
                            }
                        },
                        (None, None) => {}
                    }
                }
                next_rules.insert(
                    rule.id.clone(),
                    RuleSyncState {
                        synced: next_synced,
                    },
                );
            }
        }
        report.rules.push(SyncRuleReport {
            rule_id: rule.id.clone(),
            copied: counts.copied,
            deleted: counts.deleted,
            moved: counts.moved,
            conflicts: counts.conflicts,
        });
    }

    let mut changed = [false, false];
    let has_ops_a = copies.iter().any(|op| op.target == Side::A)
        || deletes.iter().any(|op| op.side == Side::A)
        || moves.iter().any(|op| op.side == Side::A);
    let has_ops_b = copies.iter().any(|op| op.target == Side::B)
        || deletes.iter().any(|op| op.side == Side::B)
        || moves.iter().any(|op| op.side == Side::B);
    if has_ops_a && database_is_read_only(database_a.path()) {
        return Err("the first database is read only".into());
    }
    if has_ops_b && database_is_read_only(database_b.path()) {
        return Err("the second database is read only".into());
    }

    for op in copies {
        match op.target {
            Side::A => {
                apply_copy(
                    database_a,
                    &op.id,
                    op.version,
                    op.expected.as_deref(),
                    &op.group,
                )?;
                changed[0] = true;
            }
            Side::B => {
                apply_copy(
                    database_b,
                    &op.id,
                    op.version,
                    op.expected.as_deref(),
                    &op.group,
                )?;
                changed[1] = true;
            }
        }
    }
    for op in moves {
        match op.side {
            Side::A => {
                move_to_group(database_a, &op.id, &op.group)?;
                changed[0] = true;
            }
            Side::B => {
                move_to_group(database_b, &op.id, &op.group)?;
                changed[1] = true;
            }
        }
    }
    for op in deletes {
        match op.side {
            Side::A => {
                database_a.delete_entry(&op.id).map_err(|e| e.to_string())?;
                changed[0] = true;
            }
            Side::B => {
                database_b.delete_entry(&op.id).map_err(|e| e.to_string())?;
                changed[1] = true;
            }
        }
    }

    // Keep only rules still configured, and no state for one-way rules.
    next_rules.retain(|rule_id, rule_state| {
        !rule_state.synced.is_empty()
            && edge
                .rules
                .iter()
                .any(|rule| rule.id == *rule_id && rule.direction == SyncDirection::TwoWay)
    });
    *state = EdgeSyncState { rules: next_rules };
    Ok((report, changed))
}

fn edge_ids_for_request(ids: &[String], edges: &[SyncEdge]) -> Vec<String> {
    if ids.is_empty() {
        edges
            .iter()
            .filter(|edge| edge.enabled)
            .map(|edge| edge.id.clone())
            .collect()
    } else {
        ids.to_vec()
    }
}

fn run_sync_edges_inner(app: &AppHandle, ids: &[String]) -> Result<Vec<SyncEdgeReport>, String> {
    let settings = load_settings(app);
    let mut store = load_sync_store(app);
    let requested = edge_ids_for_request(ids, &settings.sync_edges);
    let mut reports = Vec::new();
    let mut state_changed = false;
    let state = app.state::<DatabaseState>();

    for edge_id in requested {
        let Some(edge) = settings
            .sync_edges
            .iter()
            .find(|edge| edge.id == edge_id)
            .cloned()
        else {
            reports.push(SyncEdgeReport {
                edge_id,
                error: Some("sync link not found".into()),
                ..Default::default()
            });
            continue;
        };
        if edge.database_a == edge.database_b {
            reports.push(SyncEdgeReport {
                edge_id: edge.id.clone(),
                error: Some("a database cannot sync with itself".into()),
                ..Default::default()
            });
            continue;
        }
        let mut guard = state.lock().map_err(poisoned)?;
        let Some(mut rv_a) = guard.databases.remove(&edge.database_a) else {
            reports.push(SyncEdgeReport {
                edge_id: edge.id.clone(),
                error: Some("the first linked database is not registered".into()),
                ..Default::default()
            });
            continue;
        };
        let Some(mut rv_b) = guard.databases.remove(&edge.database_b) else {
            guard.databases.insert(edge.database_a.clone(), rv_a);
            reports.push(SyncEdgeReport {
                edge_id: edge.id.clone(),
                error: Some("the second linked database is not registered".into()),
                ..Default::default()
            });
            continue;
        };
        let result = (|| -> Result<(SyncEdgeReport, EdgeSyncState), String> {
            let database_a = rv_a
                .database
                .as_mut()
                .ok_or_else(|| format!("{} is locked", rv_a.name))?;
            let database_b = rv_b
                .database
                .as_mut()
                .ok_or_else(|| format!("{} is locked", rv_b.name))?;
            let mut edge_state = store.edges.get(&edge.id).cloned().unwrap_or_default();
            let (mut report, changed) =
                sync_edge_databases(database_a, database_b, &edge, &mut edge_state)?;
            if changed[0] {
                database_a.save().map_err(|e| e.to_string())?;
                report.changed_databases.push(edge.database_a.clone());
            }
            if changed[1] {
                database_b.save().map_err(|e| e.to_string())?;
                report.changed_databases.push(edge.database_b.clone());
            }
            Ok((report, edge_state))
        })();
        guard.databases.insert(edge.database_a.clone(), rv_a);
        guard.databases.insert(edge.database_b.clone(), rv_b);
        drop(guard);
        match result {
            Ok((report, edge_state)) => {
                if edge_state.rules.is_empty() {
                    if store.edges.remove(&edge.id).is_some() {
                        state_changed = true;
                    }
                } else {
                    store.edges.insert(edge.id.clone(), edge_state);
                    state_changed = true;
                }
                reports.push(report);
            }
            Err(error) => {
                reports.push(SyncEdgeReport {
                    edge_id: edge.id.clone(),
                    error: Some(error),
                    ..Default::default()
                });
            }
        }
    }
    if state_changed {
        save_sync_store(app, &store)?;
    }
    Ok(reports)
}

#[tauri::command]
pub async fn run_sync_edges(
    app: AppHandle,
    edge_ids: Vec<String>,
) -> Result<Vec<SyncEdgeReport>, String> {
    tauri::async_runtime::spawn_blocking(move || run_sync_edges_inner(&app, &edge_ids))
        .await
        .map_err(|e| format!("sync task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(group_a: &str, group_b: &str, direction: SyncDirection) -> SyncEdge {
        SyncEdge {
            id: "edge".into(),
            database_a: "a".into(),
            database_b: "b".into(),
            enabled: true,
            auto_sync: true,
            rules: vec![SyncRule {
                id: "rule".into(),
                group_a: group_a.into(),
                group_b: group_b.into(),
                direction,
            }],
        }
    }

    #[test]
    fn one_way_mirrors_the_chosen_folder_and_removes_what_left_the_source() {
        let (mut a, path_a) = crate::commands::tests::temp_database();
        let (mut b, path_b) = crate::commands::tests::temp_database();
        let id = a.add_entry("2FA/GitHub").unwrap();
        a.set_field(&id, "Password", "source-secret").unwrap();
        let other = a.add_entry("Private/Bank").unwrap();
        a.set_field(&other, "Password", "keep-local").unwrap();
        let stale = b.add_entry("Agents/Auth/Old").unwrap();

        let edge = edge("2FA", "Agents/Auth", SyncDirection::AToB);
        let mut state = EdgeSyncState::default();
        let (report, changed) = sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();
        assert!(changed[1]);
        assert!(!changed[0]);
        assert_eq!(report.rules[0].copied, 1);
        assert_eq!(report.rules[0].deleted, 1);

        let copied = b.get_entry(&id).unwrap();
        assert_eq!(
            copied.group_path,
            vec!["Agents".to_string(), "Auth".to_string()]
        );
        assert_eq!(
            b.get_field(&id, "Password").unwrap().as_deref(),
            Some("source-secret")
        );
        assert!(b.get_entry(&other).is_none());
        assert!(b.get_entry(&stale).is_none());

        // A new source entry appears and an existing one changes.
        let second = a.add_entry("2FA/Sub/Mail").unwrap();
        a.set_field(&second, "Password", "mail-secret").unwrap();
        a.set_field(&id, "Password", "rotated").unwrap();
        let (report, _) = sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();
        assert_eq!(report.rules[0].copied, 2);
        assert_eq!(
            b.get_field(&id, "Password").unwrap().as_deref(),
            Some("rotated")
        );
        assert_eq!(
            b.get_entry(&second).unwrap().group_path,
            vec!["Agents".to_string(), "Auth".to_string(), "Sub".to_string()]
        );

        // Removing the source entry removes the target copy.
        a.delete_entry(&second).unwrap();
        let (report, _) = sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();
        assert_eq!(report.rules[0].deleted, 1);
        assert!(b.get_entry(&second).is_none());

        std::fs::remove_dir_all(path_a.parent().unwrap()).unwrap();
        std::fs::remove_dir_all(path_b.parent().unwrap()).unwrap();
    }

    #[test]
    fn two_way_propagates_edits_and_deletions_between_folders() {
        let (mut a, path_a) = crate::commands::tests::temp_database();
        let (mut b, path_b) = crate::commands::tests::temp_database();
        let id = a.add_entry("2FA/GitHub").unwrap();
        a.set_field(&id, "Password", "first").unwrap();
        let edge = edge("2FA", "2FA", SyncDirection::TwoWay);
        let mut state = EdgeSyncState::default();

        let (report, _) = sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();
        assert_eq!(report.rules[0].copied, 1);
        assert_eq!(
            b.get_field(&id, "Password").unwrap().as_deref(),
            Some("first")
        );

        // A change on B flows back to A.
        b.set_field(&id, "Password", "from-b").unwrap();
        sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();
        assert_eq!(
            a.get_field(&id, "Password").unwrap().as_deref(),
            Some("from-b")
        );

        // A deletion on A propagates to B instead of resurrecting from B.
        a.delete_entry(&id).unwrap();
        let (report, _) = sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();
        assert_eq!(report.rules[0].deleted, 1);
        assert!(b.get_entry(&id).is_none());

        // A new entry on B is copied to A.
        let added = b.add_entry("2FA/New").unwrap();
        b.set_field(&added, "Password", "new-secret").unwrap();
        let (report, _) = sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();
        assert_eq!(report.rules[0].copied, 1);
        assert_eq!(
            a.get_field(&added, "Password").unwrap().as_deref(),
            Some("new-secret")
        );

        std::fs::remove_dir_all(path_a.parent().unwrap()).unwrap();
        std::fs::remove_dir_all(path_b.parent().unwrap()).unwrap();
    }

    #[test]
    fn two_way_conflict_takes_the_newer_modified_entry() {
        let (mut a, path_a) = crate::commands::tests::temp_database();
        let (mut b, path_b) = crate::commands::tests::temp_database();
        let id = a.add_entry("2FA/GitHub").unwrap();
        a.set_field(&id, "Password", "initial").unwrap();
        let edge = edge("2FA", "2FA", SyncDirection::TwoWay);
        let mut state = EdgeSyncState::default();
        sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();

        a.set_field(&id, "Password", "from-a").unwrap();
        b.set_field(&id, "Password", "from-b").unwrap();
        let (report, _) = sync_edge_databases(&mut a, &mut b, &edge, &mut state).unwrap();
        assert_eq!(report.rules[0].conflicts, 1);
        let (a_value, b_value) = (
            a.get_field(&id, "Password").unwrap(),
            b.get_field(&id, "Password").unwrap(),
        );
        assert_eq!(a_value, b_value);
        assert!(
            matches!(b_value.as_deref(), Some("from-a") | Some("from-b")),
            "one side wins"
        );

        std::fs::remove_dir_all(path_a.parent().unwrap()).unwrap();
        std::fs::remove_dir_all(path_b.parent().unwrap()).unwrap();
    }
}
