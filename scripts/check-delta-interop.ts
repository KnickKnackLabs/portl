// Invoked only by the opt-in portl-core delta_interop test, not by Portl.
import assert from "node:assert/strict";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";

const source = Bun.argv[2];
assert(source && isAbsolute(source) && source.endsWith(".ts"), "expected trusted local OMP TypeScript source");
assert(Bun.semver.satisfies(Bun.version, ">=1.4.5"), "requires Bun >= 1.4.5");

// The only workspace import is a header name for the unrelated HTTP allowlist.
// Supply its pi-wire 19.8.2 value offline; import the entire OMP file unchanged.
Bun.plugin({
  name: "omp-wire-header",
  setup(builder) {
    builder.module("@oh-my-pi/pi-wire", () => ({
      loader: "object",
      exports: { STENCIL_SPEED_HEADER: "x-stencil-speed" },
    }));
  },
});
// The trusted upstream module path is supplied by the test runner at runtime.
const { decodeTunnelDelta, encodeTunnelDelta, tunnelBodySum } = await import(pathToFileURL(source).href);

interface Vector {
  body: string;
  anchor: { seq: number; body: string; resp: string } | null;
  base: number;
  keep: number;
  len: number;
  sum: string;
  payload: string;
}

const vectors: Vector[] = JSON.parse(await Bun.stdin.text());
const payloads = vectors.map((v) => {
  const body = Buffer.from(v.body, "base64");
  const payload = Buffer.from(v.payload, "base64");
  const anchor = v.anchor ? {
    seq: v.anchor.seq,
    body: Buffer.from(v.anchor.body, "base64"),
    resp: Buffer.from(v.anchor.resp, "base64"),
  } : undefined;
  const header = { path: "/", h: {}, base: v.base, keep: v.keep, len: v.len, sum: v.sum, plen: payload.length };
  const decoded = decodeTunnelDelta(header, payload, anchor);
  assert(body.equals(decoded), "Rust body mismatch");

  const badDelta = { name: "TunnelDeltaError", code: "bad_delta" };
  assert.throws(() => decodeTunnelDelta({ ...header, len: v.len + 1 }, payload, anchor), badDelta);
  const sum = (BigInt(`0x${v.sum}`) ^ 1n).toString(16).padStart(16, "0");
  assert.throws(() => decodeTunnelDelta({ ...header, sum }, payload, anchor), badDelta);
  const corrupt = Buffer.from(payload);
  corrupt[corrupt.length - 1] ^= 1;
  assert.throws(() => decodeTunnelDelta(header, corrupt, anchor), badDelta);
  if (anchor) {
    assert.throws(() => decodeTunnelDelta(header, payload, undefined), { code: "base_unknown" });
    if (anchor.resp.length) {
      const missing = { ...anchor, resp: Buffer.alloc(0) };
      assert.throws(() => decodeTunnelDelta(header, payload, missing), badDelta);
    }
  }

  const encoded = encodeTunnelDelta(body, anchor);
  assert(encoded.base === v.base && encoded.keep === v.keep, "anchor metadata mismatch");
  assert(body.length === v.len && tunnelBodySum(body) === v.sum, "body metadata mismatch");
  return Buffer.from(encoded.payload).toString("base64");
});
await Bun.write(Bun.stdout, JSON.stringify(payloads));
