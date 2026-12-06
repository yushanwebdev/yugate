// The origin nothing should reach: records every request and answers nothing useful.
import { empty, startFixture } from "./lib/server.mjs";

export const startElsewhere = (options) => startFixture({ ...options, name: "elsewhere", handle: () => empty(404) });
