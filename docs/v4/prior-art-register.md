# FORACE V4 — Prior-Art Register

**Purpose:** Track the works and technical sources that must be compared with FORACE V4. This register records the current research handoff and identifies evidence still required. It is not a claim that the listed works have been exhaustively reviewed or that worldwide novelty has been established.

## 1. Closest and directly relevant works

| Work | Relevance | Current finding from the targeted investigation | Evidence still to preserve |
|---|---|---|---|
| WALRUS — *Reconstructing Deleted and Encrypted SQLite WAL Pages from Unallocated Space* (2026) | Closest direct work on encrypted SQLite WAL remnant recovery | The inspected paper/source was reported not to implement the specific inverse cumulative checksum-state adjacency mechanism proposed here. WALRUS remains a major comparator for acquisition, fragment merging and encrypted-WAL recovery. | Full bibliographic record, paper copy, stable URL, source repository/revision, exact pages/sections and tested code paths |
| Scalpel3 — *A High-Performance Data Carving Architecture for Recovery of Fragmented Files* (2026) | General fragmented carving and extensible checksum-guided reconstruction | Establishes prior art in general fragmented-file carving and checksum-guided reconstruction. FORACE V4 must not claim generic checksum-guided carving or inverse CRC as novel. | Full paper, stable URL, source revision, exact sections and detailed feature comparison |
| SQLite WAL format specification | Defines WAL header/frame structure and checksum behavior | Establishes the underlying WAL format and sequential cumulative checksum behavior. | Exact specification snapshot/access date and exact relevant sections |
| SQLite `src/wal.c` | Executable reference for checksum implementation | Must be traced at the exact SQLite revision used by SQLCipher 4.5.6. | Pinned source commit/tag, checksum call path and source-line references |

## 2. Additional forensic tools, repositories and patents

| Source | Relevance | Current status | Required next action |
|---|---|---|---|
| FQLite | SQLite forensic analysis and WAL auditing | Investigated as a related tool; no exact inverse-state adjacency implementation identified in the reviewed material | Pin repository revision and record exact WAL handling behavior |
| WO2024172475A1 | Patent relating to sequential WAL checksum validation | Identified as relevant prior art | Retrieve official patent record and compare claims/specification with the proposed mechanism |
| CN121187865B | Patent concerning AI-based iOS message recovery and SQLite WAL analysis | Identified as adjacent forensic prior art | Retrieve official patent record and inspect claims and technical disclosure |
| CN120973599A/B (verify publication/grant identifier) | Patent concerning iOS backup and recovery | Identified as adjacent recovery prior art; exact identifier/status must be checked | Verify official family, publication and grant records before citation |
| Other SQLite forensic repositories | Practical WAL parsing, recovery and carving behavior | Search scope remains open | Record repository URL, commit hash, tested code paths and limitations |

## 3. Novelty boundary

The proposed research contribution is limited to:

> Inverse SQLite cumulative WAL checksum-state matching to discover directed immediate-adjacency relationships among unordered surviving encrypted WAL frame candidates, without the original WAL header or SQLCipher decryption key, subject to verification that the required checksum input is available from the target on-disk frame representation.

The project does **not** claim novelty for:

- Encrypted SQLite WAL recovery generally.
- SQLite WAL checksums or sequential checksum validation.
- General checksum inversion, inverse CRC, or checksum-guided carving.
- Fragmented-file carving or generic graph-based reconstruction.
- Salt-based WAL generation grouping.

## 4. Mandatory evidence record for each source

Before the source is cited in a paper, record:

1. Full title and author/inventor list.
2. Publication venue, date, volume/pages or patent publication/grant metadata.
3. Stable DOI, publisher URL, official patent URL or repository URL.
4. Exact paper version, repository commit, release tag or patent family member inspected.
5. Relevant page, section, claim, source file and line range.
6. What the source actually demonstrates.
7. What it does not demonstrate, based only on inspected evidence.
8. How it differs from FORACE V4.
9. Date inspected and local archival filename/hash where permitted.

Search-result snippets and titles alone are not sufficient evidence for a novelty claim.

## 5. Current conclusion and caveat

The preceding targeted investigation reported that no exact implementation of the proposed inverse cumulative SQLite WAL checksum-state adjacency mechanism was found in the sources examined. That finding is a scoped screening result only. It does not establish absolute novelty, non-obviousness, freedom to operate or patentability.

The literature and patent search must be expanded and documented before submission. The strongest defensible claim will depend on both this prior-art record and experimental proof that the proposed mechanism works on actual SQLCipher 4.5.6 WAL data.
