import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  computeBodyHash,
  parseProblemDetails,
  signPaymosRequest,
  verifyAndInspectWebhook,
  verifyWebhookSignature,
} from "../src/paymos/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const contractPath = path.join(__dirname, "fixtures", "contract.json");
const contract = JSON.parse(readFileSync(contractPath, "utf8")) as {
  base_url: string;
  user_agent_prefix: string;
  vectors: {
    post_signing: {
      api_key: string;
      api_secret: string;
      timestamp: string;
      method: string;
      path: string;
      query: string;
      body: string;
      body_sha256: string;
      signature: string;
      authorization: string;
    };
    post_empty_body_signing: {
      api_key: string;
      api_secret: string;
      timestamp: string;
      method: string;
      path: string;
      query: string;
      body: string;
      body_sha256: string;
      signature: string;
      authorization: string;
    };
    get_query_signing: {
      api_key: string;
      api_secret: string;
      timestamp: string;
      method: string;
      path: string;
      query: string;
      body: string;
      signature: string;
    };
    webhook: {
      secret: string;
      timestamp: number;
      now: number;
      tolerance_seconds: number;
      raw_body: string;
      signature: string;
      header: string;
    };
    ton_webhooks: {
      secret: string;
      now: number;
      vectors: Array<{
        name: string;
        event_id: string;
        event_type: string;
        version: number;
        header: string;
        raw_body: string;
        expect: Array<{ path: string[]; value: unknown }>;
      }>;
    };
    problem_details: {
      flat: Record<string, unknown>;
      multi: Record<string, unknown>;
    };
  };
};

function readPath(root: Record<string, unknown>, segments: string[]): unknown {
  let current: unknown = root;
  for (const segment of segments) {
    if (current === null || typeof current !== "object") return undefined;
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

describe("Paymos SDK conformance vectors (20/20)", () => {
  it("pins exact canonical contract metadata", () => {
    expect(contract.base_url).toBe("https://api.paymos.io");
    expect(contract.user_agent_prefix).toBe("paymos-");
    expect(contract.vectors.ton_webhooks.vectors).toHaveLength(16);
  });

  it("vector 1: post_signing matches exact body SHA-256, signature, and Authorization header", () => {
    const v = contract.vectors.post_signing;
    expect(computeBodyHash(v.body)).toBe(v.body_sha256);

    const signed = signPaymosRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      timestamp: v.timestamp,
      method: v.method,
      path: v.path,
      query: v.query,
      body: v.body,
    });

    expect(signed.bodyHash).toBe(v.body_sha256);
    expect(signed.signature).toBe(v.signature);
    expect(signed.authorization).toBe(v.authorization);
    expect(signed.headers.Authorization).toBe(v.authorization);
    expect(signed.headers["X-Request-Timestamp"]).toBe(v.timestamp);
  });

  it("vector 2: post_empty_body_signing uses empty string body hash (never sha256(''))", () => {
    const v = contract.vectors.post_empty_body_signing;
    expect(computeBodyHash("")).toBe("");
    expect(computeBodyHash(undefined)).toBe("");

    const signed = signPaymosRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      timestamp: v.timestamp,
      method: v.method,
      path: v.path,
      query: v.query,
      body: v.body,
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe(v.signature);
    expect(signed.authorization).toBe(v.authorization);
  });

  it("vector 3: get_query_signing matches exact RFC 3986 sorted query signature", () => {
    const v = contract.vectors.get_query_signing;
    const signedFromRaw = signPaymosRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      timestamp: v.timestamp,
      method: v.method,
      path: v.path,
      query: v.query,
      body: v.body,
    });
    expect(signedFromRaw.signature).toBe(v.signature);

    const signedFromObject = signPaymosRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      timestamp: v.timestamp,
      method: v.method,
      path: v.path,
      query: {
        status: ["paid_over", "paid"],
        project_id: "prj/a",
        limit: 50,
      },
    });
    expect(signedFromObject.signature).toBe(v.signature);
  });

  it("vector 4: canonical multi-v1 webhook signature verifies with exact hex match", () => {
    const v = contract.vectors.webhook;
    const result = verifyWebhookSignature({
      rawBody: v.raw_body,
      signatureHeader: v.header,
      secret: v.secret,
      nowSeconds: v.now,
      toleranceSeconds: v.tolerance_seconds,
    });

    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.timestamp).toBe(v.timestamp);
      expect(result.matchedSignature).toBe(v.signature);
      expect(result.matchedIndex).toBe(1);
      expect(result.evaluatedPairs).toBe(2);
    }
  });

  it.each(contract.vectors.ton_webhooks.vectors.map((vec, index) => [index + 5, vec.name, vec]))(
    "vector %i (%s): TON webhook verifies and matches all expected fields",
    (_num, _name, vec) => {
      const inspected = verifyAndInspectWebhook({
        rawBody: vec.raw_body,
        headers: { "X-Webhook-Signature": vec.header },
        secret: contract.vectors.ton_webhooks.secret,
        nowSeconds: contract.vectors.ton_webhooks.now,
      });

      expect(inspected.ok).toBe(true);
      if (inspected.ok) {
        expect(inspected.eventId).toBe(vec.event_id);
        expect(inspected.eventType).toBe(vec.event_type);
        expect(inspected.knownEventType).toBe(true);
        expect(inspected.version).toBe(vec.version);
        for (const check of vec.expect) {
          expect(readPath(inspected.data, check.path)).toEqual(check.value);
        }
      }
    },
  );

  it("parses both canonical RFC 9457 problem_details fixtures", () => {
    const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
    expect(flat).toEqual({
      type: "about:blank",
      title: "Conflict",
      status: 409,
      detail: "Conflict.",
      code: "conflict",
      field: "client_request_id",
    });

    const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
    expect(multi).toEqual({
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Validation failed.",
      code: "validation_failed",
      errors: [
        {
          code: "field_required",
          field: "address",
          message: "Required.",
        },
      ],
    });
  });
});
