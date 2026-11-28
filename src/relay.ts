import { chmodSync, rmSync } from "node:fs";

import type { Socket, TCPSocketListener, UnixSocketListener } from "bun";

/** A TCP address or a Unix socket path. */
export type Endpoint =
  | { readonly unix: string }
  | { readonly hostname: string; readonly port: number };

const MAX_BUFFER = 16 * 1024 * 1024;

/** Buffers writes until the socket drains, so a slow peer does not lose data. */
export class Writer {
  private queue: Array<Uint8Array> = [];
  private ending = false;
  private size = 0;
  constructor(private readonly socket: Socket<unknown>) {}

  write(chunk: Uint8Array): boolean {
    if (this.queue.length > 0) {
      this.push(chunk);
      return this.size <= MAX_BUFFER;
    }
    const written = this.socket.write(chunk);
    if (written < chunk.byteLength) this.push(chunk.subarray(Math.max(0, written)));
    return this.size <= MAX_BUFFER;
  }

  private push(chunk: Uint8Array) {
    const copy = new Uint8Array(chunk.byteLength);
    copy.set(chunk);
    this.queue.push(copy);
    this.size += copy.byteLength;
  }

  drain() {
    while (this.queue.length > 0) {
      const head = this.queue[0];
      if (head === undefined) break;
      const written = this.socket.write(head);
      if (written < head.byteLength) {
        this.queue[0] = head.subarray(Math.max(0, written));
        this.size -= Math.max(0, written);
        return;
      }
      this.queue.shift();
      this.size -= head.byteLength;
    }
    if (this.ending) this.socket.end();
  }

  end() {
    if (this.queue.length === 0) this.socket.end();
    else this.ending = true;
  }
}

type Side = {
  writer?: Writer | undefined;
  peer?: Socket<Side> | undefined;
  peerWriter?: Writer | undefined;
  early: Array<Uint8Array>;
  closed: boolean;
  first: boolean;
};

export type Listener = { readonly stop: () => void; readonly endpoint: Endpoint };

/**
 * Optional hook that sees the first bytes of a connection. It returns the target to dial and
 * the bytes to forward (or a reply for the client and no target, to refuse).
 */
export type Handshake = (
  first: Uint8Array,
) => Promise<
  | { readonly target: Endpoint; readonly forward?: Uint8Array; readonly reply?: Uint8Array }
  | { readonly target?: undefined; readonly reply: Uint8Array }
  | undefined
>;

const dial = (endpoint: Endpoint, side: Socket<Side>) => {
  const handlers = {
    open(peer: Socket<Side>) {
      peer.data.peer = side;
      peer.data.writer = new Writer(peer as Socket<unknown>);
      peer.data.peerWriter = side.data.writer;
    },
    data(peer: Socket<Side>, chunk: Uint8Array) {
      if (peer.data.peerWriter?.write(chunk) === false) peer.end();
    },
    drain(peer: Socket<Side>) {
      peer.data.writer?.drain();
    },
    close(peer: Socket<Side>) {
      peer.data.closed = true;
      side.data.writer?.end();
    },
    error(peer: Socket<Side>) {
      peer.data.closed = true;
      side.data.writer?.end();
    },
    connectError() {
      side.data.writer?.end();
    },
  };
  const data: Side = { early: [], closed: false, first: false };
  return "unix" in endpoint
    ? Bun.connect<Side>({ unix: endpoint.unix, data, socket: handlers })
    : Bun.connect<Side>({
        hostname: endpoint.hostname,
        port: endpoint.port,
        data,
        socket: handlers,
      });
};

/**
 * Listen on `listen` and pipe every connection to `target()`. `target` may return undefined
 * to refuse the connection (for example when a grant is revoked).
 */
export const relay = (
  listen: Endpoint,
  target: () => Endpoint | undefined,
  options: { readonly handshake?: Handshake; readonly socketMode?: number } = {},
): Listener => {
  const handlers = {
    open(client: Socket<Side>) {
      client.data = { early: [], closed: false, first: true };
      client.data.writer = new Writer(client as Socket<unknown>);
      if (options.handshake !== undefined) return;
      const to = target();
      if (to === undefined) {
        client.end();
        return;
      }
      connectTo(client, to, undefined);
    },
    data(client: Socket<Side>, chunk: Uint8Array) {
      if (client.data.first && options.handshake !== undefined) {
        client.data.first = false;
        const copy = new Uint8Array(chunk);
        void options.handshake(copy).then((result) => {
          if (result === undefined) {
            client.end();
            return;
          }
          if (result.reply !== undefined) client.data.writer?.write(result.reply);
          if (result.target === undefined) {
            client.data.writer?.end();
            return;
          }
          connectTo(client, result.target, result.forward);
        });
        return;
      }
      const writer = client.data.peerWriter;
      if (writer === undefined) {
        const copy = new Uint8Array(chunk.byteLength);
        copy.set(chunk);
        client.data.early.push(copy);
      } else if (!writer.write(chunk)) {
        client.end();
      }
    },
    drain(client: Socket<Side>) {
      client.data.writer?.drain();
    },
    close(client: Socket<Side>) {
      client.data.closed = true;
      client.data.peerWriter?.end();
      client.data.peer?.end();
    },
    error(client: Socket<Side>) {
      client.data.closed = true;
      client.data.peer?.end();
    },
  };

  const connectTo = (client: Socket<Side>, to: Endpoint, forward: Uint8Array | undefined) => {
    dial(to, client)
      .then((peer) => {
        client.data.peer = peer;
        client.data.peerWriter = peer.data.writer;
        if (client.data.closed) {
          peer.end();
          return;
        }
        if (forward !== undefined && forward.byteLength > 0) peer.data.writer?.write(forward);
        for (const chunk of client.data.early) peer.data.writer?.write(chunk);
        client.data.early = [];
      })
      .catch(() => client.data.writer?.end());
  };

  let server: TCPSocketListener<Side> | UnixSocketListener<Side>;
  if ("unix" in listen) {
    rmSync(listen.unix, { force: true });
    server = Bun.listen<Side>({ unix: listen.unix, socket: handlers });
    chmodSync(listen.unix, options.socketMode ?? 0o600);
  } else {
    server = Bun.listen<Side>({ hostname: listen.hostname, port: listen.port, socket: handlers });
  }
  const endpoint: Endpoint =
    "unix" in listen
      ? listen
      : { hostname: listen.hostname, port: (server as TCPSocketListener<Side>).port };
  return {
    endpoint,
    stop: () => {
      server.stop(true);
      if ("unix" in listen) rmSync(listen.unix, { force: true });
    },
  };
};
