# DEFENDER — Download File Category Filtering Report (Phase 3.4 Update)

**Date:** 2026-12-25  
**Python Tests:** `29/29` passed (`0.517s`)  
**Node.js Tests:** `95/95` passed (`15` suites, `452.92 ms`)  
**Live Chrome Verification:** Google Chrome `159.0.8154.113` on Windows 11 (`0` console errors)

---

## 1. Category Policies

### Scanned by Default
- **Documents:** `PDF, DOC, DOCX, XLS, XLSX, PPT, PPTX, RTF`
- **Executables:** `EXE, DLL, MSI, SYS, SCR`
- **Scripts:** `JS, VBS, BAT, CMD, PS1, PY, SH`
- **Archives:** `ZIP, RAR, 7Z, TAR, GZ`
- **Android Packages:** `APK`

### Skipped by Default (`SKIPPED_BY_POLICY`, No SHA-256, Never Labelled `CLEAN`)
- **Images:** `JPG, JPEG, PNG, GIF, BMP, WEBP, TIFF, SVG`
- **Audio:** `MP3, WAV, AAC, FLAC, OGG, M4A, WMA`
- **Videos:** `MP4, MKV, AVI, MOV, WEBM, WMV, MPEG`

### Critical Security Exceptions (Never Skipped)
Before any skip policy is applied, `evaluate_scan_policy` in [file_inspector.py](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/agent/defender_agent/file_inspector.py) checks:
1. **Double extensions** (`photo.jpg.exe`, `video.mp4.bat`)
2. **RTLO spoofing** (`\u202e`, etc.)
3. **4 KB magic-byte header** (`pe_executable`, `elf_executable`, `macho_executable`, `script_text`, or `<script>`/HTML/PowerShell payloads)
4. **Signature-to-extension match** (e.g. `photo.jpg` with `MZ` header is NOT skipped and is flagged `SUSPICIOUS` with `EXECUTABLE_DISGUISED_AS_MEDIA`).
5. **Unknown binary formats** remain `UNKNOWN` (never `SKIPPED_BY_POLICY` and never `CLEAN`).

---

## 2. Files Changed
- **[file_inspector.py](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/agent/defender_agent/file_inspector.py):** Added `DEFAULT_SCAN_PREFERENCES`, expanded magic-byte detection (audio/video/images/archives/documents), `evaluate_scan_policy`, and `EXECUTABLE_DISGUISED_AS_MEDIA` / `SCRIPT_DISGUISED_AS_MEDIA`.
- **[message_validator.py](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/agent/defender_agent/message_validator.py) & [main.py](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/agent/defender_agent/main.py):** Added `scanPreferences` schema validation and `SKIPPED_BY_POLICY` response path (skipping `compute_sha256_streaming`).
- **[downloads.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/storage/downloads.js):** Added `DEFAULT_SCAN_PREFERENCES`, `getScanPreferences`, and `saveScanPreferences`.
- **[settings.html](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/pages/settings.html), [settings.css](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/pages/settings.css), [settings.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/pages/settings.js):** Added **Download Scan Preferences** UI with 8 category toggles.
- **[translations.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/i18n/translations.js) & [background.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/background.js):** Added `en`, `hi`, `te` translations and wired `scanPreferences` + `SKIPPED_BY_POLICY` notification handling.
- **Tests:** [test_category_filter.py](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/agent/tests/test_category_filter.py) and [phase34-file-intelligence.test.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/tests/phase34-file-intelligence.test.js).

---

## 3. Verification Results
- **Python (`python -m unittest discover -s agent/tests -v`):** `29/29` passed (`0.517s`), covering PDF/ZIP/EXE scanning, JPG/MP3/MP4 skipping without SHA-256, EXE-as-JPG, script-as-MP4, double extensions, RTLO, unknown binary (`UNKNOWN`), and custom preference overrides.
- **Node.js (`node --test tests/*.test.js`):** `95/95` passed (`15` suites, `452.92 ms`).
- **Live Chrome (`159.0.8154.113`):** Real Chrome download of `guide.pdf` returned `CLEAN` with matching SHA-256; real Chrome download of `photo.png` returned `SKIPPED_BY_POLICY` with `hasSha256: false` and `0` console errors.

## 4. Limitations
- Media files with valid headers that embed malicious payloads *after* the first 4 KB header (e.g. polyglot steganography) are not inspected when that media category is disabled.
- Antivirus scanning (Defender/ClamAV) and quarantine remain out of scope until Phase 3.5.
