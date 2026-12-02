# FORACE V4 — Phase 1: Research Foundation and Problem Definition

**Working title:** Keyless Reconstruction of Fragmented Encrypted SQLite WAL Sequences Using Inverse Cumulative Checksum-State Matching  
**Target implementation:** SQLCipher 4.5.6  
**Status:** Research foundation / pre-implementation  
**Branch:** `v4/research-foundation`

> **Research-status notice:** This document defines the question, hypotheses, scope and evaluation plan. It does not report experimental results, establish worldwide novelty, or claim that SQLCipher 4.5.6 checksum-input compatibility has already been demonstrated.

## 1. Research identity

FORACE V4 investigates whether the cumulative checksum recurrence used by SQLite Write-Ahead Logging (WAL) can be inverted to infer directed immediate-adjacency relationships among surviving, unordered encrypted WAL frame candidates. The intended operating conditions are that the original 32-byte WAL header and the SQLCipher decryption key are unavailable.

The project is not intended to decrypt database pages or recover plaintext records. Its intended output is an evidence-supported ordering of surviving encrypted frames, including unresolved alternatives, missing-frame gaps and provenance.

| Attribute | Definition |
|---|---|
| Domain | Digital forensics; database forensics |
| Initial target | SQLCipher 4.5.6 |
| Artifact | SQLite WAL frames containing encrypted database-page payloads |
| Primary mechanism | Inverse cumulative checksum-state matching |
| Required key | None, subject to verification of the actual checksum input representation |
| Original WAL header | Not required for internal frame-to-frame adjacency discovery |
| Output | Candidate ordered encrypted frame sequences and forensic metadata |
| Research style | Mathematical derivation, controlled implementation and comparative experiments |

## 2. Background and technical premise

SQLite WAL files consist of a 32-byte WAL header followed by frames. Each frame contains a 24-byte frame header and one database-page payload. For a 4096-byte page, a frame is 4120 bytes.

SQLite's WAL checksum maintains two 32-bit accumulators. For a checksum input pair of 32-bit words \(x_0,x_1\), and a preceding state \((s_0,s_1)\), the forward transition is:

\[
s'_0=(s_0+x_0+s_1)\bmod 2^{32}
\]
\[
s'_1=(s_1+x_1+s'_0)\bmod 2^{32}
\]

The algebraic inverse is:

\[
s_1=(s'_1-x_1-s'_0)\bmod 2^{32}
\]
\[
s_0=(s'_0-x_0-s_1)\bmod 2^{32}
\]

For known input words and a known ending state, this recovers the unique preceding state for that transition. Applying the inverse across all checksum input pairs for a candidate frame yields a candidate required starting state for that frame.

Let \(E(A)\) be the stored ending checksum state of candidate frame A and \(R(B)\) the inverse-derived required starting state of candidate frame B. The proposed immediate-adjacency test is:

\[
E(A)=R(B) \quad\Longrightarrow\quad A\rightarrow B
\]

The equality establishes checksum-state compatibility under the assumed frame and checksum-input model. It is not cryptographic authentication and does not by itself prove historical authenticity.

### 2.1 What the WAL header's absence means

For two internal consecutive frames A and B, B's required starting state should equal A's stored ending state. The original WAL header's initial checksum state is not needed to test this internal relationship.

However, without the original WAL header or another independent anchor, internal adjacency alone does not necessarily identify the original first frame or establish an absolute generation start. FORACE V4 must report internal sequence reconstruction separately from absolute anchoring.

### 2.2 SQLCipher compatibility is an open technical question

The initial target is SQLCipher 4.5.6. It must be established from the exact target source and controlled encrypted-WAL experiments which bytes are supplied to SQLite's WAL checksum routine after SQLCipher's page-codec processing. The method may use only bytes that survive in the candidate frame and are available without decryption.

It is not acceptable to assume that the on-disk encrypted payload is necessarily identical to the checksum input. This is a Phase 2/experimental gate. No keyless compatibility claim is considered established until this is tested against real SQLCipher 4.5.6 WAL files.

## 3. Problem statement

Encrypted SQLite databases are used by applications to protect stored data. When an application uses Write-Ahead Logging, database changes may remain in a separate WAL file before checkpointing. After deletion or storage reuse, portions of a WAL may survive in unallocated space or other forensic acquisition regions. Those remnants may be fragmented, misaligned, mixed with unrelated data, stripped of the original WAL header, or recovered without the database's decryption key.

Identifying individual encrypted WAL remnants does not necessarily establish their original logical order. Conventional sequential checksum validation evaluates a proposed frame sequence; it does not, by itself, generate adjacency relationships from an unordered collection of surviving frame candidates.

This research investigates whether the reversible algebraic structure of SQLite's cumulative WAL checksum can be used to derive the checksum state required immediately before each candidate frame is processed. By matching each candidate's inverse-derived required starting state against the stored ending states of other candidates, the research will assess whether directed immediate-adjacency relationships can be discovered without the original WAL header or SQLCipher decryption key.

The proposed FORACE V4 framework will combine candidate-fragment identification and frame assembly with inverse checksum-state computation, candidate-state matching, generation-aware graph construction and uncertainty-preserving sequence reconstruction. It will initially target SQLCipher 4.5.6 and will be evaluated using ground-truth WAL files under controlled shuffling, fragmentation, missing-data, overwrite, multiple-generation and noise conditions.

The research will measure whether the mechanism discovers correct immediate adjacencies, how often it produces false or ambiguous relationships, how fragmentation affects the prerequisite recovery of complete frames, and whether the method provides measurable value over structural, salt-based and sequential-validation baselines.

The intended outcome is a reproducible forensic method and prototype for ordering surviving encrypted WAL frames. It does not aim to recover plaintext, decrypt database pages, reconstruct bytes that no longer survive, or guarantee recovery of every original frame.

## 4. Research gap and novelty boundary

The research gap is deliberately narrow:

> The investigation and evaluation of inverse SQLite cumulative WAL checksum-state matching as a mechanism for discovering directed immediate-adjacency relationships among unordered surviving encrypted WAL frame candidates, without the original WAL header or decryption key.

The following are **not** claimed as novel in isolation:

- Encrypted SQLite WAL recovery.
- SQLite WAL checksum validation.
- General checksum inversion or reversible checksum arithmetic.
- Generic checksum-guided carving or fragmented-file reconstruction.
- Salt-based grouping, graph representations or sequence assembly.

### 4.1 Prior-art positioning

| Prior work / technology | Relevant established capability | FORACE V4 distinction to investigate |
|---|---|---|
| SQLite WAL format and implementation | WAL frame structure and cumulative checksum validation | Reverse-derived predecessor-state matching across unordered candidates |
| WALRUS (2026), *Reconstructing Deleted and Encrypted SQLite WAL Pages from Unallocated Space* | Directly relevant encrypted WAL remnant recovery and reconstruction | The investigated paper/source did not establish the specific inverse cumulative checksum-state adjacency mechanism |
| Scalpel3 (2026), *A High-Performance Data Carving Architecture for Recovery of Fragmented Files* | General fragmented carving and extensible reconstruction/validation strategies | No claim of novelty for generic carving; investigate the SQLite-specific inverse-state relation mechanism |
| FQLite and other SQLite forensic tooling | SQLite forensic analysis and WAL examination | Not assumed to implement the proposed unordered inverse-state adjacency method |
| Sequential WAL checksum validation | Checks whether a candidate ordered sequence is checksum-consistent | FORACE V4 attempts to discover candidate edges before a complete order is known |

**Prior-art qualification:** The preceding investigation reported no exact implementation of the proposed mechanism in the sources examined. This is a targeted screening result, not proof of worldwide absolute novelty or legal patentability. The exact bibliographic records, versions, source snapshots, access dates and relevant passages must be retained in the project's prior-art register before publication.

### 4.2 Contribution claim discipline

The project may claim a contribution only if experiments establish that the inverse-state operation is correctly applied to the target artifact and that its adjacency evidence adds value beyond existing baselines. It must not claim to be the first system for encrypted WAL recovery, checksum-guided carving, or fragmented-file reconstruction.

## 5. Research objectives

### Primary objectives

- **O1 — Mathematical formalization:** Derive and document the inverse of SQLite's cumulative WAL checksum transition under unsigned 32-bit modular arithmetic.
- **O2 — Target compatibility:** Establish the exact checksum input representation used by SQLCipher 4.5.6 and determine whether it is recoverable from surviving on-disk frame bytes without decryption.
- **O3 — Adjacency discovery:** Develop the inverse-state calculation and matching rule for identifying candidate immediate predecessor relationships.
- **O4 — Sequence reconstruction:** Investigate directed-graph methods for assembling compatible candidate edges into partial or complete surviving sequences.
- **O5 — Fragment handling:** Investigate candidate frame boundary detection and assembly from fragmented, misaligned storage regions.

### Supporting objectives

- **O6:** Separate WAL generations using surviving salts and other independent metadata, while treating salts as constraints rather than proof of adjacency.
- **O7:** Quantify collisions, ambiguous matches, duplicate candidates, manipulated checksums, torn frames and missing intermediate frames.
- **O8:** Determine experimentally whether ML improves fragment classification, boundary detection or ambiguous-candidate ranking over deterministic methods.
- **O9:** Produce ground-truth datasets, reproducible experiments, provenance records and a comparative evaluation.

## 6. Research questions and hypotheses

| ID | Research question |
|---|---|
| RQ1 | Can SQLite's cumulative WAL checksum recurrence be inverted correctly to recover a candidate frame's required predecessor state? |
| RQ2 | Does the SQLCipher 4.5.6 on-disk frame representation expose the checksum input needed for keyless inverse-state computation? |
| RQ3 | Can matching inverse-derived required starting states against stored ending states identify immediate adjacency in unordered candidate collections? |
| RQ4 | How accurately can frame sequences be reconstructed when candidate frames are distributed across fragmented and misaligned storage regions? |
| RQ5 | How do missing frames, partial overwrites, duplicates and multiple WAL generations affect reconstruction? |
| RQ6 | How frequently do checksum collisions or manipulated checksums produce false or ambiguous edges? |
| RQ7 | Does the proposed method improve reconstruction over structural, salt-based and sequential-checksum baselines? |
| RQ8 | Does ML provide a measurable improvement over deterministic fragment detection or candidate ranking? |

### Primary hypothesis (H1)

For complete candidate frames whose checksum inputs are correctly identified, inverse cumulative checksum-state computation can recover the required starting state, and equality between that state and another candidate's stored ending state can identify a candidate immediate-predecessor relationship.

### Secondary hypotheses

- **H2:** Internal adjacency discovery does not require the original WAL header's initial checksum state.
- **H3:** The mechanism can operate without the SQLCipher key if the exact checksum input is recoverable from surviving frame bytes.
- **H4:** Independent metadata and generation constraints can reduce false or cross-generation matches.
- **H5:** Missing intermediate frames can be represented as gaps without falsely asserting that non-consecutive surviving frames are adjacent.

All hypotheses are untested until supported by controlled experiments.

## 7. Scope

### In scope

- SQLCipher 4.5.6 as the initial target.
- SQLite WAL frame structure and checksum behavior.
- Encrypted page payloads and surviving frame headers.
- Key-unavailable and original-WAL-header-unavailable experiments.
- Inverse cumulative checksum-state calculation.
- Candidate predecessor-state matching and directed graph construction.
- Fragmented and misaligned frame acquisition and assembly.
- Multiple WAL generations and surviving salt metadata.
- Partial sequences, missing-frame gaps and ambiguity reporting.
- Deterministic baseline and optional ML comparison.
- Forensic provenance, reproducibility and uncertainty reporting.

### Out of scope

- Recovering SQLCipher keys or decrypting pages.
- Recovering plaintext database records.
- Reconstructing overwritten or otherwise absent bytes.
- Guaranteeing complete recovery of all original WAL frames.
- Treating checksum compatibility as cryptographic authentication.
- Bridging arbitrary missing-frame gaps using the single-frame inverse recurrence.
- Generalizing to every SQLCipher release, SQLite configuration or encrypted database format without separate verification.

### Initial experimental parameters

| Parameter | Initial setting |
|---|---|
| SQLCipher | 4.5.6 |
| Database page size | 4096 bytes initially |
| WAL header | 32 bytes; unavailable in primary test condition |
| Frame header | 24 bytes |
| Frame size at 4096-byte pages | 4120 bytes |
| Storage cluster | 4096 bytes initially |
| Checksum state | Two 32-bit words (64 bits total) |
| Arithmetic | Modulo \(2^{32}\) |
| Decryption key | Unavailable to reconstruction process |
| Fragmentation | 1, 2, 4, 8, 16, 32 and 100–200 clusters, plus misaligned boundaries |
| Storage ordering | Shuffled / unordered |
| Reconstruction unit | Complete candidate WAL frame |

Page size and checksum byte order must be inferred, supplied as experimental parameters, or tested explicitly. The project is header-independent for internal adjacency discovery, not parameter-free.

## 8. Assumptions and constraints

| ID | Assumption / constraint | Treatment |
|---|---|---|
| A1 | Some bytes of relevant WAL frames survive | Necessary; recovery cannot recreate absent bytes |
| A2 | Candidate frame boundaries can be identified or hypothesized | Evaluated as a separate acquisition problem |
| A3 | Stored frame ending checksum bytes survive | Required for direct state matching |
| A4 | The exact checksum input can be obtained without decryption | Critical SQLCipher compatibility gate |
| A5 | Page size and checksum byte order are known or inferable | Must be tested; never silently assumed |
| A6 | Salts may survive in frame headers | Used as generation constraints, not sole proof |
| A7 | Multiple generations and unrelated high-entropy data may coexist | Included in robustness tests |
| A8 | Frames may be torn, incomplete, duplicated or overwritten | Must be detected and represented |
| A9 | Checksum collisions are possible | False-match rate must be measured |
| A10 | An adversary may deliberately recompute checksums | Checksum matching is not treated as authentication |

### 8.1 Immediate adjacency versus gap bridging

If the original sequence is A → B → C and B is absent, inverse processing of C recovers the state after B, not the ending state of A. Therefore, the proposed single-frame relation cannot infer A → C merely because B is missing. The output must preserve a gap or unresolved relationship.

### 8.2 Sequence anchoring

Internal edges may form a chain or several disconnected components. Without the original WAL header's initial checksum state, the first frame of a component is not necessarily identifiable as the original generation's first frame. Absolute start/end anchoring and commit interpretation are separate questions.

### 8.3 Checksum limitations

A checksum-state match is evidence of mathematical compatibility, not proof of authenticity. A 64-bit state can collide, and a party able to alter data and recompute checksums may construct compatible candidates. Reports must use terms such as *candidate adjacency*, *checksum-state compatible* and *ambiguous edge*, not *cryptographically authenticated*.

## 9. Proposed research workflow

1. **Acquisition:** Preserve source images and record hashes, offsets and acquisition metadata.
2. **Candidate discovery:** Scan relevant regions for possible WAL frame material without assuming cluster-aligned boundaries.
3. **Frame assembly:** Assemble complete candidate frame byte ranges; retain alternative assemblies and their source offsets.
4. **Metadata extraction:** Parse candidate page number, commit marker, salts and stored ending checksum, subject to structural validation.
5. **Checksum-input verification:** Apply only the checksum input model established for the exact SQLCipher 4.5.6 build/configuration.
6. **Inverse-state calculation:** Reverse the checksum recurrence over each complete candidate frame's checksum input.
7. **State matching:** Match required starting states against candidate stored ending states.
8. **Constraint application:** Apply generation, structural and other independently justified constraints.
9. **Graph analysis:** Identify chains, branches, cycles, disconnected components and ambiguous alternatives.
10. **Forensic output:** Export candidate sequences, gaps, offsets, evidence, rejected candidates and uncertainty metadata.

This workflow is a research architecture, not a claim that all stages have been implemented.

## 10. Experimental design and evaluation

### 10.1 Ground-truth dataset

Generate controlled databases and WAL files using the exact SQLCipher 4.5.6 target. Preserve ground-truth frame ordering, frame bytes, generation membership, transaction/commit context, and original storage offsets before applying experimental transformations.

Construct test images with:

- Shuffled complete frames.
- Missing WAL headers.
- Unavailable decryption keys to the reconstruction process.
- Fragmented and misaligned frames.
- Missing intermediate frames.
- Multiple WAL generations.
- Duplicate fragments and overlapping candidate regions.
- Partial overwrites and torn frames.
- Unrelated high-entropy data and false candidate boundaries.
- Different tested page-size and checksum-byte-order conditions.

Fragmentation levels include 1, 2, 4, 8, 16, 32 and 100–200 clusters. The 4096-byte cluster / 4120-byte frame mismatch must be represented explicitly.

### 10.2 Baselines

1. **Structural/salt-only baseline:** Candidate identification and grouping using structural metadata and salts, without inverse-state matching or decryption.
2. **Sequential checksum validation:** Validate a proposed order using the target checksum implementation; report that this validates candidate sequences rather than independently discovering their order.
3. **Inverse-state method:** The proposed method on the same candidate frames.
4. **WALRUS comparison:** Compare with WALRUS where source, environment and experimental inputs permit a fair reproducible run. Document unavailable features or incompatible assumptions rather than inventing results.
5. **Scalpel3 comparison:** Evaluate a SQLite-WAL-specific carving/validation strategy where feasible. Do not attribute the proposed method to Scalpel3 or claim generic carving novelty.

### 10.3 Metrics

| Metric | Definition / purpose |
|---|---|
| Adjacency precision | Correct reported immediate-adjacency edges divided by all reported edges |
| Adjacency recall | Correctly recovered ground-truth immediate edges divided by recoverable ground-truth edges |
| Exact sequence accuracy | Fraction of evaluated sequences reconstructed in exact ground-truth order |
| Frame recovery rate | Surviving ground-truth frames correctly recovered |
| False adjacency rate | Incorrect adjacency edges relative to the defined candidate/ground-truth denominator |
| Cross-generation error rate | Incorrect edges joining distinct WAL generations |
| Ambiguity rate | Candidate frames or positions with multiple plausible predecessor/successor relationships |
| Fragment assembly accuracy | Correctly assembled candidate frames relative to ground truth |
| Runtime and memory | Resource cost under controlled dataset sizes |

Denominators, treatment of unrecoverable frames and treatment of ambiguous edges must be defined in the experiment protocol before results are reported. Frame recovery and adjacency accuracy are separate outcomes.

## 11. Robustness and adversarial evaluation

The system will be tested against:

- Random checksum-state collisions and empirically observed false matches.
- Deliberately recomputed frame checksums.
- Duplicate and overlapping fragments.
- Missing intermediate frames.
- Incorrect page-size assumptions.
- Incorrect checksum byte-order assumptions.
- Salt changes and generation resets.
- Torn or partially overwritten frames.
- Incomplete checksum fields.
- Noisy images and false candidate boundaries.
- Branching graphs and multiple equally compatible candidates.

The evaluation must distinguish naturally occurring corruption from deliberate manipulation.

## 12. Expected contributions

These are expected contributions, not completed results or individually established novelty claims.

- **C1 — Formal model:** A formal derivation and correctness analysis of inverse SQLite cumulative WAL checksum-state computation.
- **C2 — Keyless, header-independent internal state recovery:** An experimentally validated method to derive candidate required predecessor states from surviving target-version frame representations, if SQLCipher compatibility is established.
- **C3 — Directed adjacency discovery:** A state-matching mechanism and graph model for discovering candidate immediate relationships among unordered frames.
- **C4 — Forensic integration:** A fragmentation-aware workflow that combines frame assembly with state-based adjacency evidence.
- **C5 — Uncertainty-aware reconstruction:** Explicit treatment of missing frames, ambiguous edges, multiple generations and provenance.
- **C6 — Reproducible evaluation:** Ground-truth datasets and comparative protocols for testing the method against meaningful baselines.

The central proposed contribution is C2 together with C3. C1 is a necessary mathematical foundation; C4–C6 establish forensic utility and reproducibility.

## 13. Decision gates

| Gate | Question | Evidence required before proceeding |
|---|---|---|
| G1 — Mathematical correctness | Does the inverse recover the exact prior state? | Formal proof plus randomized and boundary/property tests |
| G2 — SQLCipher compatibility | Are checksum input bytes recoverable from encrypted on-disk frames? | Exact 4.5.6 source trace and controlled real-WAL experiments |
| G3 — Adjacency validity | Do matches recover true immediate edges in shuffled complete frames? | Ground-truth precision, recall and false-match measurements |
| G4 — Fragment feasibility | Can complete candidate frames be assembled from realistic misaligned fragments? | Boundary and assembly evaluation across fragmentation levels |
| G5 — Comparative value | Does the method add value over baselines? | Reproducible comparative results and limitations |

G2 is a critical gate. If the on-disk encrypted representation does not expose the checksum input needed by the inverse operation, the keyless claim cannot be retained unchanged. The discrepancy must be investigated and documented before choosing any alternative.

## 14. Validity threats and limitations

- **Implementation validity:** The checksum implementation, byte order, word alignment and SQLCipher codec path may be misunderstood. Mitigation: trace the exact target source and compare against controlled files.
- **Dataset validity:** Synthetic fragmentation may not represent all real storage behaviors. Mitigation: document transformations and avoid broad generalization.
- **Baseline fairness:** WALRUS and Scalpel3 may have different inputs, assumptions or environments. Mitigation: disclose adaptations and compare only equivalent capabilities.
- **Checksum collision risk:** State equality is not authentication. Mitigation: measure false matches and report ambiguity.
- **Parameter dependence:** Page size and checksum byte order may be unknown when the WAL header is absent. Mitigation: test inference and sensitivity explicitly.
- **Version dependence:** Results for SQLCipher 4.5.6 do not automatically generalize to other releases or configurations.
- **Fragment completeness:** The inverse method requires complete checksum input and a surviving ending checksum for a candidate frame. Fragment assembly remains a prerequisite.

## 15. Phase 1 completion criteria

Phase 1 is considered complete when the project team accepts:

- The formal problem statement and narrow research gap.
- The distinction between complete-frame adjacency discovery and fragment assembly.
- The primary and secondary research questions and hypotheses.
- The scope, assumptions and explicit exclusions.
- The ground-truth and baseline evaluation plan.
- The decision gates, especially SQLCipher checksum-input compatibility.
- The discipline that no results, benchmarks or absolute novelty claims are reported before evidence exists.

## 16. Next phase

**Phase 2 — Mathematical Foundation** begins with a source-grounded specification of SQLite's WAL checksum algorithm: input byte ranges, word ordering, pair processing, accumulator update order, stored checksum representation and exact target-version behavior. It then derives the full-frame inverse operation, proves the adjacency condition, and analyzes collisions and ambiguity.

No implementation is authorized by this Phase 1 document. Coding begins only after the mathematical specification and test design are sufficiently clear.

## References and source-tracking policy

The following primary technical sources should be pinned to exact versions/commits during Phase 2:

- SQLite file format — WAL format: https://www.sqlite.org/fileformat.html#walformat
- SQLite source — WAL implementation: https://github.com/sqlite/sqlite/blob/master/src/wal.c
- SQLCipher source repository: https://github.com/sqlcipher/sqlcipher (use the exact 4.5.6 tag/commit, not the moving default branch)

The following prior-art works were part of the preceding targeted investigation. Their exact bibliographic metadata, publication links, source revisions and inspected passages must be captured in the separate prior-art register before submission:

- WALRUS, *Reconstructing Deleted and Encrypted SQLite WAL Pages from Unallocated Space* (2026).
- Scalpel3, *A High-Performance Data Carving Architecture for Recovery of Fragmented Files* (2026).
- FQLite and relevant SQLite forensic repositories.
- WO2024172475A1, concerning sequential WAL checksum validation.
- CN121187865B and CN120973599B, concerning iOS recovery and SQLite WAL analysis.

**Citation integrity:** Do not cite a paper based only on a title or search-result snippet. Retain the full paper/patent, stable URL, version/date, relevant page/section and the precise claim it supports. This document intentionally avoids asserting unverified bibliographic details.
