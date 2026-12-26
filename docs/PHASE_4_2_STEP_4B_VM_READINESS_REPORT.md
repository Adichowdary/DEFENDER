# DEFENDER — Phase 4.2 Step 4B: Windows 11 VMware Test Environment Preparation

**Final Status:** **`STEP 4B BLOCKED`**  
**Date:** 2026-12-26  
**Project:** `C:\Users\adich\OneDrive\Desktop\DEFENDER`

> **Strict Compliance Confirmations:**
> - `DEFENDER-Setup-1.0.0.exe` was **not** executed.
> - No Windows 11 ISO was downloaded, no VM was created, and no OS was installed.
> - No Windows host settings, BIOS/UEFI settings, Registry keys, Microsoft Defender settings, or existing VMs (including `kali-linux-2026.1-vmware-amd64`) were modified.
> - No DEFENDER source code was modified and no Git commits/pushes were made.

---

## 1. Host Hardware and OS Findings

| Component | Observed Value |
| :--- | :--- |
| **Host OS (Actual)** | Microsoft Windows 11 Home Single Language, Version `10.0.26300`, Build `26300`, 64-bit *(note: prompt listed Windows 10; actual host is Windows 11)* |
| **System Model** | ASUS TUF Gaming F15 `FX507ZC4_FX507ZC4` |
| **BIOS** | American Megatrends International, LLC. `FX507ZC4.312` (`12/3/2024`) |
| **CPU** | 12th Gen Intel(R) Core(TM) i5-12500H (`12` cores, `16` logical processors) |
| **Host Virtualization & VBS** | `systeminfo`: `"A hypervisor has been detected"`; `Win32_DeviceGuard`: `VirtualizationBasedSecurityStatus = 2` (Running), `SecurityServicesRunning = {2}` (HVCI/Memory Integrity active) |
| **Host Secure Boot** | Enabled (`UEFISecureBootEnabled = 1`) |
| **Physical RAM** | `16,005 MB` (`15.63 GiB`) total; `4,002,312 KB` (`~3.82 GiB`) free at inspection |
| **Disk (`C:` OS)** | `449.26 GB` total, **`59.81 GB` free** (single internal partition) |

---

## 2. VMware Version and Compatibility

| Item | Observed Value |
| :--- | :--- |
| **Product** | VMware Workstation `17.5.2 build-23775571` (`17.5.2.23775571`) |
| **Install Path** | `C:\Program Files (x86)\VMware\VMware Workstation\` (`vmware.exe` and `vmrun.exe` verified present) |
| **Windows 11 Guest Support** | Supported natively in Workstation 17.5.2 (UEFI, Secure Boot, Virtual TPM 2.0 with VM Encryption, Windows Hypervisor Platform / VBS coexistence) |
| **Existing VM Inventory (`inventory.vmls`)** | `kali-linux-2026.1-vmware-amd64` (`78.91 GB` in `C:\vm ware\kali-linux-2026.1-vmware-amd64 (1)\`), `Metasploitable2-Linux` (`1.80 GB`), `Windows 10 x64` (`C:\New folder\Windows 10 x64.vmx`) |

---

## 3. RAM and Disk Feasibility

- **CPU:** **Feasible.** The i5-12500H (12 cores / 16 threads) easily meets Windows 11 requirements (≥ 2 cores, ≥ 1 GHz, 64-bit) while leaving ample CPU headroom for the host.
- **RAM:** **Feasible with host discipline.** Host has `15.63 GiB` total, with `~3.82 GiB` free during active desktop/IDE use. Assigning **4 GB (minimum)** or **6 GB (recommended)** to the guest requires closing heavy host applications (browser tabs, extra IDEs) during VM test runs so the host retains ~10 GB and avoids heavy paging.
- **Disk Space:** **NOT FEASIBLE currently (Blocker).** Only **`59.81 GB`** is free on `C:`. A compliant Windows 11 guest requires a **64 GB** virtual disk (even thin-provisioned at ~22–30 GB initial install, plus Chrome, test files, and VMware snapshots growing to ~35–45 GB), plus ~6 GB for the official ISO and a **15–20 GB** safety buffer for the host OS. Attempting this on `59.81 GB` risks filling `C:` and destabilizing the host.

---

## 4. Windows 11 VM Configuration Recommendation

| Setting | Recommended Value | Rationale |
| :--- | :--- | :--- |
| **Edition** | Windows 11 Home or Pro (64-bit, English) | Matches target end-user environment (`Windows 11` x64) without requiring volume licensing; can run unactivated briefly for disposable installer/QA testing |
| **Guest CPU** | `2` processors × `2` cores (`4` vCPUs total) | Exceeds Windows 11 minimum (2 cores) while leaving 12 logical processors for host |
| **Guest RAM** | `4096 MB` (4 GB) min / `6144 MB` (6 GB) target | Meets 4 GB Win 11 minimum; 6 GB prevents guest swapping during Chrome + Defender + installer verification |
| **Virtual Disk** | `64 GB` NVMe/SCSI, **thin-provisioned** (split/growable `.vmdk`, **not** preallocated) | Satisfies Microsoft's 64 GB storage check while consuming only actual used blocks (~25–35 GB) |
| **Firmware** | **UEFI** | Required for Windows 11 and Secure Boot |
| **Secure Boot** | **Enabled** | Required for compliant Windows 11 installation (no requirement bypass) |
| **Virtual TPM** | **vTPM 2.0** (with VMware VM Encryption enabled) | Required by Windows 11; supported directly by VMware Workstation 17.5.2 |
| **Network** | **NAT** initially; **Host-Only / Disconnected** during failure/offline tests | Isolates guest from LAN; allows controlled Chrome download/extension testing when needed and easy disconnect for offline/tamper tests |
| **VM Tools** | VMware Tools installed inside guest | Required for clean shutdown, clipboard/shared-folder transfer of `DEFENDER-Setup-1.0.0.exe`, and display scaling |

---

## 5. Official ISO Requirements and Availability

- **Local Availability:** **Not found.** Read-only searches across `Downloads`, `Desktop`, `Documents`, `C:\ISO`, and `C:\vm ware` found **no Windows 11 ISO** (VMware MRU only lists `Win10_22H2_English_x64v1.iso` and `ubuntu-24.04.4-desktop-amd64.iso`).
- **Official Source Required:** Download the official **Windows 11 Multi-edition ISO (x64)** directly from Microsoft (`https://www.microsoft.com/software-download/windows11`), ~5.5–6.5 GB, and verify its published SHA-256 checksum before attaching to the VM.

---

## 6. TPM and Secure Boot Feasibility

- **Feasible without host BIOS changes.** VMware Workstation 17.5.2 provides **Virtual TPM 2.0** and **UEFI Secure Boot** in software for the guest VM.
- **Note:** Adding a Virtual TPM 2.0 in VMware Workstation requires enabling **VM Encryption** (password-protected `.vmx`/NVRAM). Use a disposable test encryption password dedicated only to this test VM.
- **Hardware-requirement compliance:** No registry bypasses (`LabConfig` / `BypassTPMCheck` / `BypassSecureBootCheck`) are needed or permitted.

---

## 7. VM Isolation and Snapshot Strategy

### Disposable Test Environment Design
- **Accounts:** Create one local standard Windows test user (`defender_tester`) and, for DPAPI cross-user tests, a second local test user (`defender_other`). Use **no** personal Microsoft account, personal email, personal files, or personal downloads.
- **Test Directory:** `C:\DefenderTest\` inside the guest containing only:
  - Copied `DEFENDER-Setup-1.0.0.exe` (verified by SHA-256 `1E00AFCE5679638364DDD810278F734E4EC090550ED7553FAAFC6319282CB5E2`)
  - Harmless test artifacts (benign `.pdf`, `.txt`, `.zip`, `.ps1` test script)
- **Network Control:** Start in **NAT** to install Chrome and load the DEFENDER extension; disconnect NIC (or switch to Host-Only) during offline/failure/rollback tests.

### Required VMware Snapshots & Test Matrix
1. **`SNAP-01-CLEAN-BASE`:** Fresh Windows 11 + VMware Tools + Chrome (with DEFENDER extension loaded), **before** running `DEFENDER-Setup-1.0.0.exe`.
2. **`SNAP-02-FRESH-INSTALLED`:** After Test 1–3 pass (fresh per-user install in `%LOCALAPPDATA%\DEFENDER`, HKCU Native Messaging registration, `PING`/`GET_DEFENDER_STATUS`, harmless file scan + quarantine entry created).
3. **`SNAP-03-PRE-UPGRADE`:** Clean state with an existing installation + at least one quarantined test file, immediately before upgrade, simulated failure, rollback, and registry restoration tests.

**Supported Test Coverage:**
1. Fresh DEFENDER installation (`PrivilegesRequired=lowest`, no UAC prompt)
2. Chrome Native Messaging end-to-end check
3. Agent status (`GET_AGENT_STATUS`, `GET_DEFENDER_STATUS`) & harmless file scanning
4. In-place upgrade testing (`bin` -> `bin_bak` staging)
5. Simulated installation failure & `DeinitializeSetup()` rollback
6. HKCU Native Messaging registry restoration
7. Quarantine preservation (`%LOCALAPPDATA%\DEFENDER\Quarantine`) across upgrade, rollback, and uninstall
8. Normal and `/VERYSILENT` uninstall verification
9. Same-user DPAPI decrypt/restore vs. different-user (`defender_other`) DPAPI rejection test (revert to `SNAP-02` / `SNAP-01` between destructive runs)

---

## 8. Expected Resource Constraints

1. **Tight Disk Capacity (`59.81 GB` free on `C:`):** Primary operational constraint; snapshots and pagefiles can rapidly consume remaining free space.
2. **Host RAM Contention (`~3.82 GiB` currently free of `15.63 GiB`):** Host applications must be trimmed before powering on a 4–6 GB VM.
3. **VBS/HVCI Coexistence:** Host VBS/Memory Integrity is active (`VirtualizationBasedSecurityStatus = 2`), meaning VMware Workstation 17.5.2 runs via Windows Hypervisor Platform (WHP), which adds slight virtualization overhead compared to bare-metal VT-x.

---

## 9. Blockers

1. **BLOCKER-1 — Insufficient Free Disk Space (`59.81 GB` free on `C:`):** Cannot safely store the ~6 GB Windows 11 ISO, a Windows 11 VM with snapshots (~35–45 GB), and a safe Windows host buffer (~15–20 GB) without freeing **at least 35–40 GB** on `C:` or attaching a secondary/external NTFS SSD (≥ 100 GB free).
2. **BLOCKER-2 — No Official Windows 11 ISO Locally Available:** No Windows 11 installation ISO exists on disk; user approval is required to download the official Microsoft Windows 11 ISO (or provide a locally verified copy).

---

## 10. Exact Next Actions Requiring User Approval

1. **Resolve Disk Space (`BLOCKER-1`):** Free at least **35–40 GB** on `C:` (for example, by archiving/removing unused files or old VMs/ISOs with user review) **or** connect an external/secondary NTFS SSD with ≥ 100 GB free for the disposable VM.
2. **Approve Official ISO Acquisition (`BLOCKER-2`):** Approve downloading the official **Windows 11 Multi-edition ISO (x64)** from Microsoft (`https://www.microsoft.com/software-download/windows11`) and verifying its SHA-256 hash.
3. **Approve VM Creation (Step 4C):** Once disk space and the verified ISO are ready, approve creating the UEFI + Secure Boot + vTPM 2.0 Windows 11 VM in VMware Workstation 17.5.2 and taking `SNAP-01-CLEAN-BASE` before any `DEFENDER-Setup-1.0.0.exe` test execution.
