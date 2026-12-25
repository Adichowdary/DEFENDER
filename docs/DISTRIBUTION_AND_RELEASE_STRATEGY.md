# DEFENDER Distribution & Release Strategy

**Parent Blueprint:** [DEFENDER_WINDOWS_DISTRIBUTION_BLUEPRINT.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/DEFENDER_WINDOWS_DISTRIBUTION_BLUEPRINT.md)

---

## 1. Distribution Options Comparison

| Criteria | Option A: Unsigned GitHub Releases + Unpacked/CRX | Option B: Signed Windows Installer (GitHub) | Option C: Chrome Web Store + Separate Agent Installer | Option D: Guided Combined Experience (CWS + Signed/Unsigned Setup) |
| :--- | :--- | :--- | :--- | :--- |
| **Direct Cost** | **₹0 / $0** | Paid Authenticode Cert (OV/EV, typically $100–$400+/yr) | **$5.00 USD** one-time CWS fee + free/paid agent | **$5.00 USD** CWS fee + optional paid Authenticode cert |
| **SmartScreen Behavior** | Shows `"Windows protected your PC"` on every new build (zero reputation) | Publisher name shown; per Microsoft Learn, **neither OV nor EV grants instant SmartScreen bypass**—reputation builds over time | Same as A/B for the Windows `.exe` | Same as A/B for the Windows `.exe` |
| **Extension ID Stability** | Fixed only with `manifest.json` `"key"` / unpacked | Fixed with `"key"` | **Permanent CWS Extension ID** | **Permanent CWS Extension ID** |
| **Update Delivery** | Manual re-download | Manual / GitHub release check | Automatic Chrome extension updates + manual/checked agent updates | Automatic Chrome updates + guided agent updates |
| **User Trust & Friction** | High friction (SmartScreen + Developer Mode in Chrome) | Medium friction (signed `.exe`, but still Developer Mode for extension) | Low browser friction, medium agent friction | **Lowest friction for ordinary users** |

---

## 2. Recommended Strategy

1. **Free Initial Release (Recommended Now — Option A -> C):**
   - Distribute `DEFENDER-Setup.exe` + `SHA256SUMS.txt` on GitHub Releases (`$0`), clearly documenting Windows SmartScreen steps for unsigned open-source builds.
   - Pair with Chrome Web Store (`$5.00 USD` one-time developer registration) as soon as ready for a permanent Extension ID and automatic extension updates.
2. **Future Professional Release (Option D):**
   - Chrome Web Store extension + Authenticode-signed `defender_agent.exe` & `DEFENDER-Setup.exe` (with RFC 3161 timestamping) so SmartScreen reputation carries across updates.
