// A `node --test` reporter: the case id of every test that ran and passed, one per line.
export default async function* caseIds(source) {
  for await (const { type, data } of source) {
    const id = type === "test:pass" && !data.skip && !data.todo && /^\[([a-z0-9-]+)\]/.exec(data.name)?.[1];
    if (id) yield `${id}\n`;
  }
}
