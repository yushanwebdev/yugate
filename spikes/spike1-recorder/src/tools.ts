// The spike's test tools. Each exists to answer one Spike 1 question.

export const DOTTED_NAME = "spike.dotted.tool.name.checks.client.display.and.rewrite.x60";
if (DOTTED_NAME.length !== 60) throw new Error(`dotted name must be 60 chars, is ${DOTTED_NAME.length}`);

export const BIG_LIST_SIZE = 200;
const FILLER_DESCRIPTION_BYTES = 2048;

export interface ToolDef {
  name: string;
  title?: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

const base: ToolDef[] = [
  {
    name: "echo",
    description: "Echo the given text back. Use to check that a basic tool call works.",
    inputSchema: {
      type: "object",
      properties: { text: { type: "string", description: "Text to echo" } },
      required: ["text"],
    },
  },
  {
    name: "toggle_big_list",
    description:
      "Turn the 200-tool list on or off for this grant (each filler tool has a ~2 KB description). Records whether a large tool list breaks the client.",
    inputSchema: {
      type: "object",
      properties: { on: { type: "boolean" } },
      required: ["on"],
    },
  },
  {
    name: "needs_scope",
    description:
      "Always answers 403 insufficient_scope (needs scope mcp:extra). Records whether the client reacts to step-up.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "header_echo",
    description:
      "Echo the region argument. The region parameter carries x-mcp-header so a modern client must send Mcp-Param-Region.",
    inputSchema: {
      type: "object",
      properties: {
        region: { type: "string", description: "Any short string", "x-mcp-header": "Region" },
        text: { type: "string" },
      },
      required: ["region"],
    },
  },
  {
    name: DOTTED_NAME,
    description: "A tool with a dotted 60-character name. Records how the client displays or rewrites it.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "slow_progress",
    description:
      "Sleeps for a few steps and streams SSE progress when the client accepts text/event-stream. Records whether the result shows up in the client's UI.",
    inputSchema: {
      type: "object",
      properties: {
        steps: { type: "integer", minimum: 1, maximum: 20, default: 5 },
        delay_ms: { type: "integer", minimum: 0, maximum: 5000, default: 1000 },
      },
    },
  },
];

function filler(i: number): ToolDef {
  const name = `filler_${String(i).padStart(3, "0")}`;
  const sentence = `Filler tool ${i} exists only to make the tool list large. Do not call it. `;
  return {
    name,
    description: sentence.repeat(Math.ceil(FILLER_DESCRIPTION_BYTES / sentence.length)).slice(0, FILLER_DESCRIPTION_BYTES),
    inputSchema: { type: "object", properties: {} },
  };
}

export function listTools(bigList: boolean): ToolDef[] {
  if (!bigList) return base;
  return [...base, ...Array.from({ length: BIG_LIST_SIZE }, (_, i) => filler(i))];
}

export function findTool(name: string, bigList: boolean): ToolDef | undefined {
  return listTools(bigList).find((t) => t.name === name);
}

/** Paths of properties carrying x-mcp-header, as [headerName, propertyPath]. */
export function mcpHeaderParams(tool: ToolDef): Array<[string, string[]]> {
  const out: Array<[string, string[]]> = [];
  const walk = (schema: unknown, path: string[]) => {
    if (!schema || typeof schema !== "object") return;
    const s = schema as Record<string, unknown>;
    if (typeof s["x-mcp-header"] === "string" && path.length > 0) out.push([s["x-mcp-header"] as string, path]);
    const props = s.properties as Record<string, unknown> | undefined;
    if (props) for (const [k, v] of Object.entries(props)) walk(v, [...path, k]);
  };
  walk(tool.inputSchema, []);
  return out;
}
