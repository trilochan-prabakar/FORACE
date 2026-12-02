# FORACE V4 — Research Track

**Working title:** Keyless Reconstruction of Fragmented Encrypted SQLite WAL Sequences Using Inverse Cumulative Checksum-State Matching

FORACE V4 is a separate research track investigating whether inverse SQLite cumulative WAL checksum-state matching can discover directed immediate-adjacency relationships among unordered surviving encrypted WAL frame candidates, without the original WAL header or SQLCipher decryption key.

**Initial target:** SQLCipher 4.5.6.

## Research status

- [x] Phase 1 — Research foundation and problem definition (drafted; awaiting review)
- [ ] Phase 2 — Mathematical foundation
- [ ] Phase 3 — Ground-truth dataset construction
- [ ] Phase 4 — Core reconstruction engine
- [ ] Phase 5 — AI/ML investigation (only if justified by measured benefit)
- [ ] Phase 6 — Experimental evaluation
- [ ] Phase 7 — Robustness testing
- [ ] Phase 8 — Final system and research paper

## Documents

- [Phase 1 — Research Foundation and Problem Definition](phase-1-research-foundation.md)
- [Prior-Art Register](prior-art-register.md)

## Research safeguards

1. FORACE V4 is kept separate from the existing FORACE V3 implementation.
2. No V3 source files are changed as part of this research track.
3. No implementation begins before the mathematical foundation and experiment design are sufficiently clear.
4. SQLCipher 4.5.6 checksum-input compatibility is an explicit experimental gate, not an assumed fact.
5. Checksum compatibility is not cryptographic authentication.
6. Missing intermediate frames are represented as gaps; the method must not invent adjacency across them.
7. Novelty claims remain narrow and evidence-based. No absolute novelty percentage is asserted.
8. No experimental results or benchmarks are reported until actually measured.

## Core research distinction

Conventional sequential checksum validation tests a proposed order. FORACE V4 investigates whether reverse-derived required starting states can generate candidate immediate-adjacency relationships from an unordered set of complete candidate frames.

Fragment identification and assembly are separate prerequisite problems and must be evaluated independently.
