// Stage 47C: Zero-dependency TypeScript `0x474B` binary wire client (`sdk/ts/gfork_client.ts`).
// Compatible with Node 22+ (native TS stripping) and Bun over TCP or AF_UNIX sockets.
import * as net from "node:net";

export const WIRE_MAGIC = 0x474b;
export const REQ_HDR_BYTES = 16;
export const RESP_HDR_BYTES = 20;
export const MAX_WIRE_KEY = 65536;
export const MAX_WIRE_VAL = 4259916;

export const OP_PING = 1;
export const OP_GET = 2;
export const OP_SET = 3;
export const OP_DEL = 4;
export const OP_INCR = 6;
export const OP_LSN = 7;
export const OP_AUTH = 16;

export const ST_OK = 0;
export const ST_NOT_FOUND = 1;
export const ST_ERR = 2;

export interface GforkResponse {
  status: number;
  reqId: number;
  lsn: bigint;
  value: Uint8Array;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function encodeRequest(op: number, reqId: number, key: Uint8Array, value: Uint8Array): Uint8Array {
  const out = new Uint8Array(REQ_HDR_BYTES + key.byteLength + value.byteLength);
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  dv.setUint16(0, WIRE_MAGIC, true);
  out[2] = op;
  out[3] = 0;
  dv.setUint32(4, reqId >>> 0, true);
  dv.setUint32(8, key.byteLength >>> 0, true);
  dv.setUint32(12, value.byteLength >>> 0, true);
  if (key.byteLength > 0) out.set(key, REQ_HDR_BYTES);
  if (value.byteLength > 0) out.set(value, REQ_HDR_BYTES + key.byteLength);
  return out;
}

export class GforkClient {
  private readonly sock: net.Socket;
  private rx = Buffer.alloc(0);
  private nextReqId = 1;
  private closedErr: Error | null = null;
  private queue: Promise<void> = Promise.resolve();
  private waiter: ((buf: Buffer) => void) | null = null;
  private errWaiter: ((err: Error) => void) | null = null;

  private constructor(sock: net.Socket) {
    this.sock = sock;
    this.sock.on("data", (chunk: Buffer) => {
      this.rx = this.rx.length === 0 ? chunk : Buffer.concat([this.rx, chunk]);
      const w = this.waiter;
      if (w) {
        this.waiter = null;
        this.errWaiter = null;
        w(this.rx);
      }
    });
    this.sock.on("error", (err: Error) => {
      this.closedErr = err;
      const ew = this.errWaiter;
      this.waiter = null;
      this.errWaiter = null;
      if (ew) ew(err);
    });
    this.sock.on("close", () => {
      if (!this.closedErr) this.closedErr = new Error("gfork_wire: socket closed");
      const ew = this.errWaiter;
      this.waiter = null;
      this.errWaiter = null;
      if (ew) ew(this.closedErr);
    });
  }

  static connectTcp(host: string, port: number): Promise<GforkClient> {
    return new Promise((resolve, reject) => {
      const s = net.createConnection({ host, port });
      s.setNoDelay(true);
      s.once("connect", () => resolve(new GforkClient(s)));
      s.once("error", reject);
    });
  }

  static connectUnix(socketPath: string): Promise<GforkClient> {
    return new Promise((resolve, reject) => {
      const s = net.createConnection({ path: socketPath });
      s.once("connect", () => resolve(new GforkClient(s)));
      s.once("error", reject);
    });
  }

  private waitData(): Promise<Buffer> {
    if (this.closedErr) return Promise.reject(this.closedErr);
    return new Promise((resolve, reject) => {
      this.waiter = resolve;
      this.errWaiter = reject;
    });
  }

  call(op: number, key: Uint8Array = new Uint8Array(0), value: Uint8Array = new Uint8Array(0)): Promise<GforkResponse> {
    if (key.byteLength > MAX_WIRE_KEY) return Promise.reject(new RangeError(`gfork_wire: key length ${key.byteLength} exceeds max ${MAX_WIRE_KEY}`));
    if (value.byteLength > MAX_WIRE_VAL) return Promise.reject(new RangeError(`gfork_wire: value length ${value.byteLength} exceeds max ${MAX_WIRE_VAL}`));
    const run = this.queue.then(() => this.callLocked(op, key, value));
    this.queue = run.then(() => {}, () => {});
    return run;
  }

  private async callLocked(op: number, key: Uint8Array, value: Uint8Array): Promise<GforkResponse> {
    if (this.closedErr) throw this.closedErr;
    const rid = (this.nextReqId++) >>> 0;
    const frame = encodeRequest(op, rid, key, value);
    this.sock.write(frame);
    while (true) {
      if (this.rx.length >= RESP_HDR_BYTES) {
        const magic = this.rx.readUInt16LE(0);
        if (magic !== WIRE_MAGIC) throw new Error(`gfork_wire: bad magic 0x${magic.toString(16)}`);
        const vlen = this.rx.readUInt32LE(16);
        if (vlen > MAX_WIRE_VAL) throw new Error(`gfork_wire: value length ${vlen} exceeds max`);
        const need = RESP_HDR_BYTES + vlen;
        if (this.rx.length >= need) {
          const status = this.rx[2];
          const rRid = this.rx.readUInt32LE(4);
          const lsn = this.rx.readBigUInt64LE(8);
          const val = new Uint8Array(this.rx.subarray(RESP_HDR_BYTES, need));
          this.rx = need === this.rx.length ? Buffer.alloc(0) : this.rx.subarray(need);
          if (rRid !== rid) throw new Error(`gfork_wire: req_id mismatch ${rRid} != ${rid}`);
          return { status, reqId: rRid, lsn, value: val };
        }
      }
      await this.waitData();
    }
  }

  async ping(): Promise<string> {
    return dec.decode((await this.call(OP_PING)).value);
  }

  set(key: string, value: string | Uint8Array): Promise<GforkResponse> {
    const vb = typeof value === "string" ? enc.encode(value) : value;
    return this.call(OP_SET, enc.encode(key), vb);
  }

  async get(key: string): Promise<Uint8Array | null> {
    const r = await this.call(OP_GET, enc.encode(key));
    if (r.status === ST_OK) return r.value;
    if (r.status === ST_NOT_FOUND) return null;
    throw new Error(`gfork_wire: server error (${r.status}): ${dec.decode(r.value)}`);
  }

  del(key: string): Promise<GforkResponse> {
    return this.call(OP_DEL, enc.encode(key));
  }

  auth(token: string): Promise<GforkResponse> {
    return this.call(OP_AUTH, enc.encode(token));
  }

  close(): void {
    this.sock.destroy();
  }
}
