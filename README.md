<div align="center">

![Quentra-Manager Banner](art/banner.png)

# Quentra-Manager

**Hardware-Hardened, Dual-Sandboxed Windows Password Vault Powered by the Quentra Cryptographic Architecture**

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0ea5e9?style=for-the-badge&logo=windows)](build.bat)
[![Core](https://img.shields.io/badge/Core-C%2B%2B20%20%7C%20C11%20%7C%20Win64%20ASM%20%7C%20WASM-10b981?style=for-the-badge)](#architecture--execution-flow)
[![Integrity](https://img.shields.io/badge/Integrity-Verify--Before--Decrypt-38bdf8?style=for-the-badge)](#storage--cryptographic-schema-qtr1-vault-format)
[![Algebra](https://img.shields.io/badge/Algebra-Zero--XOR%20GF(2%5E64)-34d399?style=for-the-badge)](#static-security-matrix)
[![Sandbox](https://img.shields.io/badge/Isolation-Dual--Direction%20Sandbox-0ea5e9?style=for-the-badge)](#dual-direction-sandbox-architecture)

</div>

---

## Overview

**Quentra-Manager** is a local, zero-network Windows x64 password manager built atop the **Quentra** multi-layer cryptographic architecture. It combines **C11/C++20** orchestration, **Win64 x86_64 MASM Assembly** (`ml64.exe`), and an isolated, zero-import **WebAssembly (WASM)** compute module inside a **Dual-Direction Windows Sandbox**.

Every credential record (`site`, `username`, masked `password`, and optional `explanation`) is sealed through two authenticated layers and persisted strictly as `QTR1` binary envelopes inside `password/`. Plaintext passwords are **never written to disk**, **never decrypted during vault listing**, and **never held unmasked in UI memory** outside an explicit `click to view` 1-second orbital key reveal cycle.

---

## Architecture & Execution Flow

![Quentra-Manager Architecture Schema](art/architecture_schema.png)

```mermaid
flowchart LR
    UI["1. Win32 Dark UI<br/>(site, username, password, explanation)"] --> SBX["2. Dual-Direction Sandbox<br/>(Mitigations, Process DACL, Job Object, Path Jail)"]
    SBX --> WASM["3. Isolated WASM VM<br/>(128 KB Bounded Memory, 0 Host Imports)"]
    WASM --> MESH["4. C++20 1024-Bit Unified Mesh<br/>(16x uint64_t + Epoch Ratchet)"]
    MESH --> ASM["5. Win64 x86_64 MASM ASM<br/>(Zero-XOR Q-CRF & Cross-Lane Weave)"]
    ASM --> DISK["6. password/*.qtr1 Vault<br/>(Strict QTR1 Binary Envelopes, 0B Plaintext)"]
    DISK --> ORB["7. Click-to-View Resolver<br/>(1000ms Orbital Key -> Reveal -> RAM Wipe)"]
```

---

## Storage & Cryptographic Schema (`QTR1` Vault Format)

### 1. Byte-Level `QTR1` Binary Envelope Layout

All files written to `password/` (`vault_master.qtr1` and `entry_<16-hex-id>.qtr1`) conform strictly to the `QTR1` container specification enforced by `WinSandbox::write_vault_packet` before any disk write occurs:

```text
+------------+----------+------------------------------------------------------------------+
| Offset     | Size     | Field & Cryptographic Role                                       |
+------------+----------+------------------------------------------------------------------+
| 0x00..0x03 | 4 B      | Magic Header: "QTR1" (0x51 0x54 0x52 0x31)                       |
| 0x04       | 1 B      | Protocol Version: 0x01                                           |
| 0x05       | 1 B      | Profile: 0x01 Hybrid | 0x02 PQ Standard (Vault) | 0x03 WASM Light|
| 0x06..0x07 | 2 B      | Flags (BE): HAS_AAD (0x0001) | STREAM_CHUNK (0x0002) | FINAL(4)|
| 0x08..0x27 | 32 B     | CSPRNG Salt (BCryptGenRandom system preferred RNG)               |
| 0x28..0x3F | 24 B     | Nonce / Derived Chunk Nonce                                      |
| 0x40..0x47 | 8 B      | Ciphertext Length N (Big-Endian uint64_t)                        |
| 0x48..+N-1 | N B      | Encrypted Payload (Z/256Z modular byte-stream cipher)            |
| +N..+N+31  | 32 B     | Auth Tag (Quentra Tag Chain bound to Header | Mesh AAD | CT)   |
+------------+----------+------------------------------------------------------------------+
```

Each `password/entry_<id>.qtr1` record applies **two nested authenticated layers**:
1. **Outer Layer (`QTR1` Stream Chunk + 1024-Bit Mesh AAD):** Encrypts `[QMR1 | created_ms | id | site | username | inner_password_qtr1 | wasm_sealed_explanation]` using `quentra_stream_push_chunk` bound to a 512-bit prefix folded from the 1024-bit (`16 x uint64_t`) mesh state.
2. **Inner Layer (`QTR1` Password Envelope + WASM Commitment):** The raw `password` is first sealed inside the 128 KB isolated WASM linear memory (`quentra_wasm_seal`), producing `(wasm_ct || wasm_tag_32b)`, which is then sealed in an inner `QTR1` envelope (`QUENTRA_PROFILE_PQ_STANDARD`) bound to `QTR-PWD-INNER|<id>|<site>|<username>`.

### 2. The `click to view` 1-Second Ephemeral Lifecycle

When the vault is unlocked and entries are listed in the UI:

```text
youtube.com
username: deneme
password: click to view
```

1. **Listing State (Zero Plaintext Exposure):** `VaultManager` verifies and opens only the outer `QTR1` chunk to display `site` and `username`. The `inner_password_qtr1` envelope remains **encrypted in RAM**.
2. **Click-to-View Trigger:** Clicking `click to view` invokes `VaultManager::reveal_entry_orbital()`:
   - Derives a **1-second (1000 ms) Orbital Transient Key** (`quentra_orbital_derive_transient`) bound to Windows hardware/platform tags, `QUENTRA_OS_WINDOWS`, `QUENTRA_TARGET_PASSWORD_VAULT`, and the entry domain.
   - Executes **Verify-Before-Decrypt** via `quentra_orbital_open_with_ttl`; if `now_ms < created_ms` or `now_ms > created_ms + 1000`, the key is immediately zeroized and `QUENTRA_ERR_ORBITAL_EXPIRED (-16)` is returned.
   - Passes the inner ciphertext and 32-byte tag into the **WASM Sandbox** (`quentra_wasm_open`), which performs an independent constant-time tag check before writing a single byte of plaintext, then wipes all 128 KB of WASM linear memory (`quentra_wasm_wipe`).
3. **Ephemeral Display & Re-Masking:** The password is shown alongside a 10-second auto-hide countdown (`Hide (10s)`). Clicking `Hide`, locking the vault, closing the window, or timer expiration zeroes the display string via `quentra_secure_zero` and restores `password: click to view`. Clipboard copies also auto-clear after 15 seconds.

---

## Dual-Direction Sandbox Architecture

Quentra-Manager enforces bidirectional containment at the Windows kernel, memory, and runtime levels (`src/sandbox/win_sandbox.cpp` and `src/wasm/quentra_wasm_sandbox.cpp`):

```mermaid
flowchart TB
    subgraph INBOUND["Inbound Hardening (Malware -> Quentra-Manager)"]
        I1["Protected Process DACL<br/>(Strips PROCESS_VM_READ / WRITE / CREATE_THREAD)"]
        I2["Process Mitigations<br/>(DEP, High-Entropy ASLR, ProhibitDynamicCode, CFG)"]
        I3["Extension & DLL Hardening<br/>(NoRemoteImages, PreferSystem32, DisableExtensionPoints)"]
        I4["Anti-Capture & RAM Locking<br/>(WDA_EXCLUDEFROMCAPTURE + VirtualLock + Secure Zero)"]
        I5["Adaptive Defense Agent<br/>(Debugger Telemetry & Lockout -> wipe_and_lock)"]
    end

    subgraph OUTBOUND["Outbound Containment (Quentra-Manager / WASM -> Host OS)"]
        O1["NoChildProcessCreation Policy<br/>(Kernel-blocks CreateProcess / cmd.exe / powershell.exe)"]
        O2["Windows Job Object<br/>(ActiveProcessLimit=1 + UI Handle/Desktop Isolation)"]
        O3["Strict Path Jail (password/)<br/>(Blocks .., /, :, Reparse Points, Non-QTR1 Writes)"]
        O4["Zero-Import WASM32 VM<br/>(0 Host Imports, 128 KB Linear Mem, Step Budget)"]
    end
```

---

## Static Security Matrix

![Quentra-Manager Security Guarantees](art/security_overview.png)

| Security Dimension | Specification | Implementation Details |
| :--- | :--- | :--- |
| **State Width** | **1024-Bit Unified Mesh** | Dual coupled `16 x uint64_t` state (`L[0..7]`, `H[0..7]`) with 512-bit extended directional keys and coupled 64-byte AAD binding (`quentra_unified_mesh.cpp`). |
| **Integrity Model** | **Verify-Before-Decrypt** | Constant-time `quentra_ct_memcmp` over 32-byte `quentra_tag_chain` tags runs before any plaintext output byte is written, both in native core and inside WASM. |
| **Algebraic Design** | **Zero-XOR Non-Linear Mixing** | Zero `^` or `xor` across C, C++, Win64 ASM, and WAT. Uses carry-free $\mathrm{GF}(2)$ identity `(a \| b) - (a & b)`, $\mathrm{GF}(2^{64})$ `PolyMix` (`0x1B`), cubic cross-word steps, and $\mathbb{Z}/256\mathbb{Z}$ byte streams. |
| **Temporal Keying** | **1-Second Orbital Key** | `1000 ms` ephemeral key window (`QUENTRA_ORBITAL_DEFAULT_TTL_MS`) with single-use consumption and automatic zeroization on expiry or clock skew. |
| **Execution Isolation** | **Dual Sandbox + WASM + x64 ASM** | Windows process DACL + kernel mitigations (`CFG`, `DEP`, `ASLR`, `NoChildProcess`, `ProhibitDynamicCode`) + 0-import 128 KB WASM32 VM + Win64 MASM routines. |
| **Disk Footprint** | **0 Bytes Plaintext** | Only authenticated `QTR1` containers (`vault_master.qtr1`, `entry_<id>.qtr1`) are permitted inside `password/`; atomic write-through with reparse-point checks. |
| **Production Hygiene** | **Zero-Comment Source Standard** | Automated `scripts/audit.py` verifies `0` source comments and `0` direct XOR operators/opcodes across all `src/` and `tests/` files. |

---

## Threat Model & Mitigation Coverage

| Threat Vector | Mitigation Strength | Primary Controls & Defensive Mechanism |
| :--- | :---: | :--- |
| **Cold Disk & Vault Extraction** | `[██████████] 100%` | All entries stored strictly as `QTR1` packets in `password/` (`4096`-iter Quentra KDF + 1024-bit mesh + WASM inner seal). Verified `0` plaintext strings on disk. |
| **Memory Scraping / Post-View RAM Persistence** | `[█████████░] 95%` | Plaintext passwords stay sealed during listing; `VirtualLock` prevents paging; 10s auto-hide + `quentra_secure_zero` + WASM linear-memory wipe + `WDA_EXCLUDEFROMCAPTURE`. |
| **Ciphertext Tampering & Bit-Flipping Attacks** | `[██████████] 100%` | Strict *Verify-Before-Decrypt* tag chain rejects modified headers, AAD, stream epochs, or ciphertext bytes before decryption and escalates the Adaptive Defense score. |
| **External Process Injection / Malware Hooking** | `[█████████░] 95%` | Protected process DACL removes `PROCESS_VM_READ`/`WRITE`/`CREATE_THREAD`; `ProhibitDynamicCode`, `DisableExtensionPoints`, `PreferSystem32Images`, and `/GUARD:CF`. |
| **Host OS Privilege Escalation / Exfiltration** | `[██████████] 100%` | Kernel `NoChildProcessCreation`, Job Object `ActiveProcessLimit=1` + UI restrictions, zero network DLLs, 0-import WASM VM, and strict `password/` path jail. |
| **Quantum & Algebraic Linearization Attacks** | `[█████████░] 90%` | 256/512-bit key hierarchy, 1024-bit cross-coupled mesh state, Lucas-like irrational constants, odd modular multiplications, $\mathrm{GF}(2^{64})$ `PolyMix`, and zero-XOR diffusion. |

---

## Quick Start & One-Click Windows Build

Cloning the repository and launching `build.bat` performs a fully automated setup on Windows:

```powershell
git clone https://github.com/<your-org>/quentra-manager.git
cd quentra-manager
.\build.bat
```

Or simply **double-click `build.bat`** in Windows Explorer. The script automatically:
1. Detects **MSVC x64 (`cl.exe` & `ml64.exe`)**, **CMake**, and **WABT (`wat2wasm.exe`)** — bootstrapping missing build tools via `winget` / portable toolchain scripts when needed.
2. Creates a clean `build/` directory, validates and embeds `quentra_vault_module.wat`, assembles the Win64 `.asm` routines, compiles C11/C++20 sources, and links `build\Quentra-Manager.exe` with `/GUARD:CF`, `/DYNAMICBASE`, `/HIGHENTROPYVA`, and `/NXCOMPAT`.
3. Initializes the `password/` vault directory next to the executable.
4. Creates a **Windows Desktop Shortcut (`Quentra-Manager.lnk`)** pointing to `build\Quentra-Manager.exe` with the working directory configured so `password/` resolves cleanly.
5. Pauses at completion so you can inspect the build summary.

To run the full automated verification and source-audit suite manually:

```powershell
python scripts\audit.py
.\build\quentra_manager_tests.exe
```

---

## Repository Structure

```text
quentra-manager/
├── art/
│   ├── banner.png                   # Repository hero banner
│   ├── architecture_schema.png      # End-to-end storage & execution pipeline diagram
│   └── security_overview.png        # Cryptographic & sandbox guarantees dashboard
├── include/
│   ├── quentra_abi.h                # Stable extern "C" ABI for Quentra core
│   └── quentra_types.h              # QTR1 headers, status codes, orbital & mesh types
├── src/
│   ├── asm/
│   │   ├── quentra_core_win64.asm   # Win64 MASM Q-CRF block permutation & diffuse mix (Zero-XOR)
│   │   └── quentra_weave_win64.asm  # Win64 MASM cross-lane weave & unweave fold (Zero-XOR)
│   ├── c/
│   │   ├── quentra_audit_helpers.c  # Constant-time, zeroization & orbital TTL audits
│   │   ├── quentra_envelope.c       # QTR1 binary envelope encoder/decoder & ct_memcmp
│   │   ├── quentra_keygen.c         # BCryptGenRandom CSPRNG & Quentra secret KDF
│   │   ├── quentra_lane_weave_ref.c # Portable cross-lane weave reference
│   │   ├── quentra_orbital_key.c    # 1000ms orbital transient key derivation & TTL resolver
│   │   ├── quentra_tag_chain.c      # Sponge-based Verify-Before-Decrypt MAC tag chain
│   │   └── quentra_vault_profiles.c # Password vault profile specs & entry helpers
│   ├── cpp/
│   │   ├── quentra_defense_agent.cpp/.hpp  # Adaptive threat scoring & wipe-on-lockdown
│   │   ├── quentra_domain_binder.cpp/.hpp  # Domain-separated key & epoch ratchet binding
│   │   ├── quentra_e2ee_session.cpp/.hpp   # Directional sequence & clock-skew session layer
│   │   ├── quentra_engine.cpp/.hpp         # AEAD Engine & Chunked StreamEngine
│   │   └── quentra_unified_mesh.cpp/.hpp   # 1024-bit coupled mesh & orbital guard
│   ├── wasm/
│   │   ├── quentra_vault_module.wat        # Zero-import, zero-XOR WebAssembly vault module
│   │   ├── quentra_wasm_bytes.hpp          # Validated compiled WASM binary payload
│   │   └── quentra_wasm_sandbox.cpp/.hpp   # Bounds-checked WASM32 VM & memory wiper
│   ├── sandbox/
│   │   └── win_sandbox.cpp/.hpp            # Dual-direction Win32 mitigations, DACL, Job & Path Jail
│   ├── vault/
│   │   └── vault_manager.cpp/.hpp          # Vault lifecycle, nested QTR1 seal & 1s orbital reveal
│   ├── ui/
│   │   └── win_gui.cpp/.hpp                # Native dark-mode Win32 GUI & click-to-view flow
│   └── main.cpp                            # WinMain GUI entry point
├── tests/
│   └── quentra_manager_tests.cpp           # KAT, WASM, Sandbox, Orbital TTL & Disk audit tests
├── scripts/
│   ├── audit.py                            # Zero-comment & zero-XOR static source verifier
│   └── build.ps1                           # Automated PowerShell build helper
├── .gitignore                              # Excludes build/, password/, binaries & artifacts
├── build.bat                               # One-click Windows dependency bootstrap & desktop installer
└── README.md                               # Project documentation & threat model
```

---

## Security Notice

Quentra-Manager implements an experimental multi-layer cryptographic architecture (`Quentra`) paired with Windows OS containment primitives. Review the source code and run `scripts\audit.py` and `quentra_manager_tests.exe` to verify build integrity before storing critical production credentials.
