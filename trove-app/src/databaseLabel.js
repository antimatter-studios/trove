// Human-facing location labels for databases. The built-in database lives in
// Trove's app data, so its filesystem path is noise rather than useful info.
export const BUILT_IN_DATABASE_LABEL = "Built-in database";

export function databaseLocation(database) {
  if (!database) return "";
  if (database.primary) return BUILT_IN_DATABASE_LABEL;
  return database.path || database.file || "";
}

export function databaseHeading(database) {
  if (!database) return "";
  if (database.primary) return BUILT_IN_DATABASE_LABEL;
  return database.path ? `${database.file} (${database.path})` : (database.file || "");
}
