/**
 * DEFENDER - Local Native Messaging Client (Phase 3.2)
 *
 * Connects to the registered local Python Native Messaging host
 * ("com.defender.native_host") without blocking the UI.
 *
 * Security guarantees:
 * - Connects only to the fixed DEFENDER host name.
 * - Handles missing host, disconnects, crashes, timeouts, and malformed JSON.
 */

export const NATIVE_HOST_NAME = "com.defender.native_host";
const DEFAULT_TIMEOUT_MS = 4000;

/**
 * Sends a single structured request to the DEFENDER native host and awaits its response.
 *
 * @param {string} type
 * @param {object} [extraPayload={}]
 * @param {{ timeoutMs?: number, chromeApi?: object }} [options={}]
 * @returns {Promise<{ ok: boolean, data?: object, errorCode?: string, error?: string }>}
 */
export function sendNativeRequest(type, extraPayload = {}, options = {}) {
  const timeoutMs = typeof options.timeoutMs === "number" ? options.timeoutMs : DEFAULT_TIMEOUT_MS;
  const chromeApi = options.chromeApi || globalThis.chrome;

  if (!chromeApi?.runtime || typeof chromeApi.runtime.connectNative !== "function") {
    return Promise.resolve({
      ok: false,
      errorCode: "NATIVE_MESSAGING_UNAVAILABLE",
      error: "Chrome Native Messaging API is unavailable."
    });
  }

  return new Promise((resolve) => {
    let settled = false;
    let port = null;
    const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        port?.disconnect();
      } catch {
        // Ignore disconnect errors during cleanup.
      }
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({
        ok: false,
        errorCode: "AGENT_TIMEOUT",
        error: "Local security agent did not respond in time."
      });
    }, timeoutMs);

    try {
      port = chromeApi.runtime.connectNative(NATIVE_HOST_NAME);
    } catch (error) {
      finish({
        ok: false,
        errorCode: "CONNECTION_FAILED",
        error: error?.message || "Could not connect to local security agent."
      });
      return;
    }

    port.onMessage.addListener((response) => {
      if (!response || typeof response !== "object" || typeof response.ok !== "boolean") {
        finish({
          ok: false,
          errorCode: "MALFORMED_RESPONSE",
          error: "Received a malformed response from the local security agent."
        });
        return;
      }

      if (response.ok) {
        finish({
          ok: true,
          type: response.type,
          requestId: response.requestId,
          data: response.data || {}
        });
      } else {
        finish({
          ok: false,
          errorCode: response.errorCode || "AGENT_ERROR",
          error: response.error || "Local security agent returned an error."
        });
      }
    });

    port.onDisconnect.addListener(() => {
      const disconnectReason = chromeApi.runtime?.lastError?.message;
      finish({
        ok: false,
        errorCode: "AGENT_DISCONNECTED",
        error: disconnectReason || "Local security agent disconnected or is not installed."
      });
    });

    try {
      port.postMessage({
        type,
        requestId,
        ...extraPayload
      });
    } catch (error) {
      finish({
        ok: false,
        errorCode: "POST_FAILED",
        error: error?.message || "Failed to send message to local security agent."
      });
    }
  });
}

export function pingAgent(options = {}) {
  return sendNativeRequest("PING", {}, options);
}

export function getAgentStatus(options = {}) {
  return sendNativeRequest("GET_AGENT_STATUS", {}, options);
}

export function getAgentVersion(options = {}) {
  return sendNativeRequest("GET_AGENT_VERSION", {}, options);
}
