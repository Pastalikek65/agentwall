//! Tamper-evident hash-chained SQLite WAL audit store and offline verifier (`ADR-0003`, `INV-08`, `INV-09`).
//!
//! Phase 3 Stage 2 implementation target (`feat/phase3-audit`): dedicated OS writer thread owning
//! bundled `rusqlite` in WAL mode (`PRAGMA synchronous = FULL`), pre-redacted canonical SHA-256
//! hash-chain persistence, periodic/shutdown external checkpoints with optional HMAC-SHA256
//! authentication, and streaming verification/export/statistics queries.
