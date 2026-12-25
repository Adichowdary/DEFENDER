# DEFENDER — Phase 2 Security Audit

## Permissions & CSP
- **`extension/manifest.json`**: Requests only `["storage"]`. No `host_permissions`, `tabs`, `history`, or `scripting` permissions.
- **Content Security Policy**: `"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';"`

## Static Code Audit
Scanned all `.js`, `.html`, and `manifest.json` files under `extension/` for `innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, and `XMLHttpRequest`:
- **0 unsafe DOM or dynamic code execution calls** found.
- **0 network requests** (`fetch` / `XMLHttpRequest`) — all analysis and decoding run locally in memory.
- All untrusted strings (URLs, evidence, findings) are rendered strictly via `textContent`.

## Resource Exhaustion & Input Safety
- `url-validator.js` enforces `MAX_URL_LENGTH = 4096` to reject oversized inputs early.
- `url-decoder.js` caps percent-decoding at 2 passes and 2,048 characters.
- `punycode.js` bounds label length at 256 characters.
- `string-similarity.js` short-circuits `damerauLevenshtein` when label length difference exceeds 3.

## Privacy Guarantees
- No automatic browsing history collection.
- Only user-initiated scans are stored locally in `chrome.storage.local` (max 20 entries).
- No external servers, paid APIs, or telemetry.
