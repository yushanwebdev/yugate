/**
 * `grant_meta.last_tool_ok_at`: when a grant last had a tool call answered by its upstream, shown by
 * `yugate grant list` and read by `check-001.sh --deployed` (001 plan step 11) as the record that a harness
 * really called a tool. One UPDATE that matches only when the last mark is a minute old, so a busy grant
 * costs at most one write a minute and a quiet call none.
 */
export const TOOL_OK_INTERVAL_MS = 60_000;

export function noteToolOk(sql: SqlStorage, grantId: string, now = Date.now()): void {
  sql.exec(
    "UPDATE grant_meta SET last_tool_ok_at = ? WHERE grant_id = ? AND revoked_at IS NULL AND (last_tool_ok_at IS NULL OR last_tool_ok_at <= ?)",
    now,
    grantId,
    now - TOOL_OK_INTERVAL_MS,
  );
}
