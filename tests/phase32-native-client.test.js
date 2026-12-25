import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  NATIVE_HOST_NAME,
  pingAgent,
  getAgentStatus,
  getAgentVersion,
  sendNativeRequest
} from "../extension/scripts/native-client.js";

describe("Phase 3.2 Native Messaging Client & Host Manifest", () => {
  it("validates native host manifest allowlisting and absence of wildcards", () => {
    const hostManifest = JSON.parse(
      fs.readFileSync(path.resolve("agent/native_host/defender_native_host.json"), "utf8")
    );
    assert.equal(hostManifest.name, NATIVE_HOST_NAME);
    assert.equal(hostManifest.type, "stdio");
    assert.deepEqual(hostManifest.allowed_origins, [
      "chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/"
    ]);
    assert.equal(hostManifest.allowed_origins.some((o) => o.includes("*")), false);
  });

  it("handles successful PING, GET_AGENT_STATUS, and GET_AGENT_VERSION responses", async () => {
    const createMockChrome = (replyData) => ({
      runtime: {
        lastError: null,
        connectNative(hostName) {
          assert.equal(hostName, NATIVE_HOST_NAME);
          let msgCb = null;
          return {
            onMessage: { addListener(cb) { msgCb = cb; } },
            onDisconnect: { addListener() {} },
            postMessage(msg) {
              setTimeout(() => {
                msgCb({ ok: true, type: msg.type, requestId: msg.requestId, data: replyData });
              }, 5);
            },
            disconnect() {}
          };
        }
      }
    });

    const p = await pingAgent({ chromeApi: createMockChrome({ pong: true }) });
    assert.equal(p.ok, true);
    assert.equal(p.data.pong, true);

    const s = await getAgentStatus({ chromeApi: createMockChrome({ status: "READY" }) });
    assert.equal(s.ok, true);
    assert.equal(s.data.status, "READY");

    const v = await getAgentVersion({ chromeApi: createMockChrome({ version: "1.0.0-stage3.2" }) });
    assert.equal(v.ok, true);
    assert.equal(v.data.version, "1.0.0-stage3.2");
  });

  it("handles missing host, agent crash/disconnect, and malformed responses safely", async () => {
    const missingHostChrome = {
      runtime: {
        lastError: { message: "Specified native messaging host not found." },
        connectNative() {
          let discCb = null;
          return {
            onMessage: { addListener() {} },
            onDisconnect: { addListener(cb) { discCb = cb; } },
            postMessage() {
              setTimeout(() => discCb(), 5);
            },
            disconnect() {}
          };
        }
      }
    };
    const missing = await pingAgent({ chromeApi: missingHostChrome });
    assert.equal(missing.ok, false);
    assert.equal(missing.errorCode, "AGENT_DISCONNECTED");

    const malformedChrome = {
      runtime: {
        lastError: null,
        connectNative() {
          let msgCb = null;
          return {
            onMessage: { addListener(cb) { msgCb = cb; } },
            onDisconnect: { addListener() {} },
            postMessage() {
              setTimeout(() => msgCb("not-an-object"), 5);
            },
            disconnect() {}
          };
        }
      }
    };
    const bad = await sendNativeRequest("PING", {}, { chromeApi: malformedChrome });
    assert.equal(bad.ok, false);
    assert.equal(bad.errorCode, "MALFORMED_RESPONSE");
  });
});
