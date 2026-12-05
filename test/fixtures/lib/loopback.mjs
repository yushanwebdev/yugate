// Preloaded into the vendored reference server, whose files must not be edited: it calls
// `listen(port)`, which would take every interface. This keeps it on loopback.
import { Server } from "node:net";
import process from "node:process";

const listen = Server.prototype.listen;
Server.prototype.listen = function (port, ...rest) {
  const done = rest.find((a) => typeof a === "function");
  return listen.call(this, Number(port), "127.0.0.1", () => {
    process.stdout.write(`listening on ${this.address().address}\n`);
    done?.call(this);
  });
};
