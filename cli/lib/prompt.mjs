// A secret and an answer from the owner: typed at a terminal, or piped on standard input (the key on
// the first line, an answer on the next). Without a piped answer, the terminal is asked.
import { closeSync, createWriteStream, openSync } from "node:fs";
import process from "node:process";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";
import { ReadStream } from "node:tty";

function ask(source, output, prompt, hidden) {
  output.write(prompt);
  // A hidden answer is echoed into nothing.
  const echo = hidden ? new Writable({ write: (_chunk, _encoding, done) => done() }) : output;
  const reader = createInterface({ input: source, output: echo, terminal: true });
  return new Promise((resolve) => {
    reader.once("line", (line) => {
      // Before close(), whose handler would otherwise answer first, with nothing.
      resolve(line);
      reader.close();
      if (hidden) output.write("\n");
    });
    reader.once("close", () => resolve(""));
  });
}

/** The controlling terminal, when standard input was used up by a pipe; "" without one. */
async function askTerminal(prompt) {
  let fd;
  try {
    fd = openSync("/dev/tty", "r+");
  } catch {
    return "";
  }
  const source = new ReadStream(fd);
  const output = createWriteStream("/dev/tty");
  try {
    return await ask(source, output, prompt, false);
  } finally {
    source.destroy();
    output.end();
    try {
      closeSync(fd);
    } catch {
      // Already closed with the stream.
    }
  }
}

export function input() {
  if (process.stdin.isTTY) {
    return {
      secret: (prompt) => ask(process.stdin, process.stderr, prompt, true),
      line: (prompt) => ask(process.stdin, process.stderr, prompt, false),
      close: () => process.stdin.pause(),
    };
  }
  let reader;
  let lines;
  const next = async () => {
    reader ??= createInterface({ input: process.stdin, crlfDelay: Infinity });
    lines ??= reader[Symbol.asyncIterator]();
    const { value, done } = await lines.next();
    return done ? null : value;
  };
  return {
    secret: async () => (await next()) ?? "",
    line: async (prompt) => {
      const piped = await next();
      return piped ?? askTerminal(prompt);
    },
    close: () => reader?.close(),
  };
}
