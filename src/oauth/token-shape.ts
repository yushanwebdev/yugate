/** The user ID every grant is issued to: yugate has one owner. */
export const OWNER_ID = "owner";

/**
 * Shape of the library's codes and tokens, `<userId>:<grantId>:<secret>`.
 * Pinned by test/library-contract.test.ts (ADR-0009).
 */
export const MCP_TOKEN_SHAPE = /^owner:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{32}$/;
