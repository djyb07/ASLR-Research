# ASLR Internals: Empirical Entropy Analysis & Practical Bypass Lab

An empirical systems-security study of **Address Space Layout Randomization (ASLR)** on x86-64 **Windows** and **Linux**, combining bit-level quantitative measurement with a progressive, three-level Linux exploitation lab.

- **Part 1 — Empirical Measurement & OS Comparison:** A cross-platform C memory probe (`probe.c`) and Python bit-level Shannon entropy analyzer (`DataAnalyzer.py`) measuring alignment granularity, active randomization masks, effective entropy, and kernel edge cases across Windows and Linux (`randomize_va_space` modes `0`, `1`, `2`, with and without `PIE`/`DYNAMIC_BASE`).
- **Part 2 — Practical Bypass Demonstrations:** Three vulnerable C binaries and standalone Python exploit scripts on Linux (under full ASLR, PIE, and NX), demonstrating ASLR bypass via explicit leak, Format String exploitation under Stack Canary, and crash-oracle brute force against a `fork()`-based TCP server with no info-leak.

---

## Repository Structure

> Adjust paths/filenames below if your local layout differs.

```text
.
├── part1_analysis/
│   ├── probe.c                  # Cross-platform C probe (CODE, HEAP, LIB, STACK)
│   └── DataAnalyzer.py          # Runner & bit-level Shannon entropy / mask analyzer
├── part2_bypass/
│   ├── level1.c                 # Explicit address leak + Stack Buffer Overflow (no canary)
│   ├── level1_ASLR_bypass.py
│   ├── level2.c                 # Format String leak + Stack Buffer Overflow (with canary)
│   ├── level2_ASLR_bypass.py
│   ├── level3.c                 # fork()-based TCP server + Stack Buffer Overflow (no info-leak)
│   └── level3_ASLR_bypass.py
└── docs/
    └── ASLR_Research_Report.pdf # Full technical write-up (Hebrew)
```

---

## Part 1: Empirical ASLR Analysis (Windows vs. Linux)

### Methodology

`probe.c` prints runtime virtual addresses for four memory regions per execution:

- **CODE:** Address of `main`
- **HEAP:** Dynamically allocated buffer via `malloc`
- **LIB:** Base address of `ntdll.dll` (`GetModuleHandleA`) on Windows; address of `printf` in `libc` (`dlsym`) on Linux
- **STACK:** Address of a local variable in `main`

`DataAnalyzer.py` executes each compiled binary **1,000 times** and computes:

1. **Unique Address Count** across all runs.
2. **Changing Bitmask** via `(OR_all ^ AND_all)` to isolate every bit that flipped at least once.
3. **Alignment Granularity** from the lowest changing bit index.
4. **Per-Bit Shannon Entropy** $H(b_i) = -(p_1 \log_2 p_1 + p_0 \log_2 p_0)$ and its sum across all 64 bits (providing a tight upper bound on true entropy without requiring $2^k$ samples).

### Summary of Measured Results (1,000 Runs per Configuration)

| OS & Configuration | Segment | Unique Addrs | Alignment | Bit-Sum Entropy | Effective Entropy |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Windows — ASLR + High-Entropy VA** | `CODE` | 1 | Static* | 0.00 | 0 bits (Per-Boot) |
| | `LIB` (`ntdll`) | 1 | Static* | 0.00 | 0 bits (Per-Boot) |
| | `STACK` | 1,000 | 16 B | 26.65 | **26 bits** (19 + 7) |
| | `HEAP` | 1,000 | 64 KB | 25.99 | **26 bits** |
| **Windows — ASLR Disabled** | `CODE` | 1 | Static (`0x140000000`) | 0.00 | 0 bits |
| | `LIB` (`ntdll`) | 1 | Static* | 0.00 | 0 bits |
| | `STACK` | 1 | Static | 0.00 | 0 bits |
| | `HEAP` | 32 | 64 KB | 5.93 | **5 bits** (Heap Mgr) |
| **Linux — Mode 2, PIE Enabled** | `CODE` | 1,000 | 4 KB | 33.79 | **32 bits** |
| | `LIB` (`libc`) | 1,000 | 2 MB | 23.00 | **23 bits** |
| | `STACK` | 1,000 | 16 B | 29.97 | **30 bits** |
| | `HEAP` | 1,000 | 4 KB | 33.80 | **32+ bits** (PIE + `brk`) |
| **Linux — Mode 2, No-PIE** | `CODE` | 1 | Static (`0x400000`) | 0.00 | 0 bits |
| | `LIB` (`libc`) | 1,000 | 2 MB | 22.98 | **23 bits** |
| | `STACK` | 1,000 | 16 B | 29.98 | **30 bits** |
| | `HEAP` | 998 | 4 KB | 18.01 | **18 bits** (`brk` only) |

*\*Windows randomizes PE executables and system DLLs per boot / image-cache lifetime to preserve physical page sharing across processes.*

### Key Architectural Findings

- **Per-Boot vs. Per-Process Randomization:** Linux randomizes executables and shared libraries on every process creation. Windows caches relocated PE/DLL images per boot (or until evicted from cache) so multiple processes can share physical RAM pages without triggering Copy-on-Write.
- **Policy Coupling in `DYNAMIC_BASE`:** On Linux, disabling PIE freezes only `CODE` (and anchors the base of `HEAP`), leaving `STACK`, `LIB`, and Mode-2 `brk` randomization intact. On Windows, stripping `DYNAMIC_BASE` acts as a process-wide compatibility flag: it drops `STACK` entropy to 0 bits and forces `STACK`/`HEAP` into low 32-bit-safe addresses (leaving only the 5-bit randomization inside `ntdll`'s user-mode heap manager).
- **9-Bit Entropy Loss in `libc` (`ASLRn't` / 2MB Alignment):** Although `vm.mmap_rnd_bits` is 32 bits, `libc` exhibits 23 bits of effective entropy due to 2MB (`PMD_SIZE`) alignment for Transparent Huge Pages (THP), locking bits `12–20`.
- **Two-Layer Windows Stack Randomization:** The Windows stack bitmask reveals a fixed block of `1`s at bits `12–20` between two random regions: 19 bits from 2MB-aligned placement in a 1TB range plus a 7-bit sub-page offset (16-byte steps across 2KB). Subtracting that offset from the unrandomized base `0x...E9C` crosses the `0x800` boundary in 22/128 cases, producing a measured borrow entropy of `~0.7` on bit 11 (matching theoretical $H(22/128) \approx 0.66$).
- **Linux `brk` Heap & Birthday Paradox Validation:** With PIE disabled and `randomize_va_space = 2`, the heap retains 18 bits of independent `brk` randomization ($2^{18} = 262,144$ positions across 1GB). Across 1,000 runs, 998 unique addresses were observed (2 collisions), matching the Birthday Paradox expectation: $\binom{1000}{2} / 2^{18} \approx 1.9$.
- **Carry/Borrow Inflation in Bit-Wise Shannon Sum:** Summing per-bit Shannon entropy assumes bit independence and therefore acts as a strict upper bound. Boundary carries/borrows explain the measured surpluses in Windows `STACK` (`26.65` vs `26`), Windows no-ASLR `HEAP` (`5.93` vs `5`), and Linux PIE `CODE`/`HEAP` (`33.80` vs `32`).

### Building & Running Part 1

**Windows (MinGW-w64 GCC):**

```powershell
gcc -Wall -Wextra probe.c -o probe_win.exe -Wl,--dynamicbase,--high-entropy-va
gcc -Wall -Wextra probe.c -o probe_win_noaslr.exe -Wl,--disable-dynamicbase,--disable-high-entropy-va
python DataAnalyzer.py probe_win.exe 1000
```

**Linux (GCC):**

```bash
gcc -Wall -Wextra -fPIE -pie probe.c -o probe_linux -ldl
gcc -Wall -Wextra -fno-pie -no-pie probe.c -o probe_linux_nopie -ldl

# Optional: inspect or switch Linux ASLR mode (0 = off, 1 = partial, 2 = full)
cat /proc/sys/kernel/randomize_va_space
python3 DataAnalyzer.py ./probe_linux 1000
```

---

## Part 2: Practical ASLR Bypass Lab (Linux x86-64)

ASLR shifts entire memory regions as contiguous blocks while preserving internal offsets. All three targets are compiled with **PIE** and **NX** enabled and run under full Linux ASLR (`randomize_va_space = 2`), with the objective of redirecting execution to an uncalled `win()` function.

| Level | Active Protections | Vulnerability / Primitive | Technique |
| :---: | :--- | :--- | :--- |
| **1** | ASLR, PIE, NX | Explicit `&main` leak + Stack BOF | Base calculation via ELF offsets (`nm`/`objdump`), 16-byte stack alignment via `ret` gadget |
| **2** | ASLR, PIE, NX, **Canary** | Format String (`printf(buf)`) + Stack BOF | Direct parameter access (`%15$p %17$p`) to leak both Canary and return address in one pass, then restore Canary during overflow |
| **3** | ASLR, PIE, NX, **Canary** | `fork()` TCP server + Stack BOF (**no leak**) | Exploits parent-to-child memory & Canary inheritance via byte-by-byte brute-force crash oracle ($7 \times 256$ max probes for Canary + partial return address recovery) |

### Building & Running Part 2

```bash
# Level 1 (no Stack Canary)
gcc -Wall -Wextra -fPIE -pie -fno-stack-protector -O0 level1.c -o level1
python3 level1_ASLR_bypass.py

# Level 2 (full protections + Format String)
gcc -Wall -Wextra -fPIE -pie -O0 level2.c -o level2
python3 level2_ASLR_bypass.py

# Level 3 (full protections + fork() server, no info-leak)
gcc -Wall -Wextra -fPIE -pie -O0 level3.c -o level3
python3 level3_ASLR_bypass.py
```

### Real-World Context

While these binaries intentionally isolate individual defense layers (using `-O0` and a `win()` target rather than full `ret2libc`/ROP chains), the underlying exploit primitives reflect real-world exploitation:

- Chaining an **info-leak** with memory corruption remains the primary way ASLR is defeated in modern software.
- Level 3 demonstrates why **fork-only network daemons** degrade Linux's per-process ASLR to per-server-launch (analogous to Windows' Per-Boot model) — the exact weakness mitigated in production software (e.g., OpenSSH) by **re-execing (`fork` + `execve`)** per connection and by hardware control-flow defenses such as **Intel CET** and **ARM PAC**.

---

## Disclaimer

All code and exploit demonstrations in this repository are strictly for educational and defensive security research in controlled local environments.
