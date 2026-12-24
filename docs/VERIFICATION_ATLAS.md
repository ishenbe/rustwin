# Verification Atlas — RustWin (RustWin Native `atlas/1` / Ishen 3.0)

> **Protocol:** `atlas/1` (`aimathatlas.org` / Doctrine Ishen 3.0) — No model family audits itself (`anthropic` != `openai` != `google` != `local_openai`). Neutral mechanical oracle outranks LLM prose. Hash-chained `.atlas/entries.jsonl` preserves every `REFUTED` and `DEAD_END` path.
> **Total claims:** 2 | `MECHANICALLY_VERIFIED`: 0 | `CROSS_FAMILY_AUDITED`: 1 | `SINGLE_FAMILY`: 0 | `CONJECTURED`: 0 | `REFUTED`: 1 | `DEAD_END`: 0 | `OPEN`: 0

## Claims & Verification Matrix

| ID | Status | Claim | Author (Family) | Critic (Family) | Mechanical Oracle | Hash |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `rwa-414e227528` | **CROSS_FAMILY_AUDITED** | v2.4.0-beta.3 hardening closes Medium-IL Tier-3 TokenOwner/DefaultDacl poisoning, IPC caller auth, OOM guard opt-in/comm | `gemini-neon` (google) | `claude-sonnet-5-6` (anthropic) | `rust-test`: **PASS** | `f4b97bfb79` |
| `rwa-d8c91e34ef` | **REFUTED** | Hardened RustWin native atlas/1 implements length-prefixed 17-field SHA-256 chain integrity, fail-closed RFC 8259 JSON p | `gemini-neon` (google) | `codex-astra` (openai) | `rust-test`: **PASS** | `1a2edc0fd0` |

## Recorded Dead Ends & Refuted Paths (Do Not Repeat)

### [REFUTED] `rwa-d8c91e34ef` — Hardened RustWin native atlas/1 implements length-prefixed 17-field SHA-256 chain integrity, fail-closed RFC 8259 JSON parsing, string-aware Lean 4 anti-cheat scanning, ambiguity-rejecting vendor-fami
- **Author:** `gemini-neon` (google) | **Critic:** `codex-astra` (openai)
- **Failure / Refutation Reason:** The eight passing tests establish selected behaviors but do not establish the full specification. The visible 17-field serialization is consistent with the stated field coverage. Strict JSON acceptance, Lean scanner completeness, vendor isolation, oracle evidence requirements, and unconditional Windows process cleanup have concrete logical gaps. The artifact is truncated at 120000 bytes, so remaining implementation, Kani harnesses, and dependency closure cannot be independently confirmed. Findings are based on static review of the supplied artifact.
- **Reproduce:** `cargo test --locked atlas`
- **Reverse Spec Check:** The implementation length-prefixes 17 canonicalized entry fields and verifies their SHA-256 linkage. It validates declared oracle metadata and resolved vendor families, performs heuristic Lean source scanning, parses JSON with configurable duplicate-key rejection, and attempts Win32 Job Object attachment after process creation. These checks establish conditional consistency, not unconditional verification or process containment.

