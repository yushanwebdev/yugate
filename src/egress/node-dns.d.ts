// The part of `node:dns` (nodejs_compat) that the second resolver backend uses.
declare module "node:dns" {
  export const promises: import("./resolve").NodeDns;
}
