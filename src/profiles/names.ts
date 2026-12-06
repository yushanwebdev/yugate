/**
 * Connection labels (and profile names, which follow the same rule): 1 to 16 lowercase letters,
 * digits and single inner hyphens (criterion 6, ADR-0007). Never `_`, so the first `__` of an
 * exposed tool name ends the label.
 */
const NAME = /^(?!.*--)[a-z0-9](?:[a-z0-9-]{0,14}[a-z0-9])?$/;

export const isName = (value: unknown): value is string => typeof value === "string" && NAME.test(value);
