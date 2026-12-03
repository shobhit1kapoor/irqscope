# IRQScope Contest Playbook

## Current contest status (December 3, 2026)

The published 2026 submission deadline, November 30, 2026, has passed. Do not describe IRQScope as entered or available in the official plugin repository until indexing is confirmed. A late submission is possible only if Hex-Rays confirms an exception. The source is an IDAPython plugin targeting IDA 9.5. Experimental release v0.1.0 is published on GitHub and its ZIP passes HCLI lint, but it has not been host-tested and official plugin indexing is pending. A Ghidra port may provide a real no-cost ARM analysis workflow, but cannot replace the required IDA extension for this contest. The contest page says IDA Free users may participate without an active Pro license; however, IDA Free does not provide ARM disassembly or IDAPython, so it cannot host-test this project as currently implemented. See the [official contest requirements and timeline](https://hex-rays.com/plugin-contest) and [IDA Free feature comparison](https://hex-rays.com/ida-free).

## Contest strategy

Hex-Rays describes plugins it likes using examples—automation, visualization/navigation/collaboration, integrations, architecture/format support, and advanced/AI techniques—but does not publish a weighted numeric scorecard. Treat those examples as a design fit, not promises about judging.

| What judges can assess | IRQScope evidence to show |
|---|---|
| Technical depth | Binary-first interrupt-context recovery, SVD semantics, a bounded interleaving witness with a concrete path |
| Immediate usefulness | The reviewer can jump from finding to the two disassembly locations and inspect the assumed hardware behavior |
| IDA fit | Results use IDA functions, EAs, xrefs, pseudocode, and an IDB-local review workflow |
| Originality | Explain PASan and IEmu as prior art, then show the narrower contribution: evidence-linked review of stripped binaries directly in IDA |
| Product quality | Clean installation, usable empty states, defensible confidence labels, fast analysis, visible limitations |
| Communication | One short demo reproducer, sample binary, README walkthrough, architecture note, and fixture results |

Avoid presenting “AI-powered” as the innovation. IRQScope's differentiator is the analysis object: a concrete, reviewable candidate execution schedule with a device contract and provenance.

## Suggested four-minute demonstration

1. **Orient (20 seconds):** open a tiny stripped Cortex-M image; show IRQScope has no server, no network transfer, and no required vendor symbols.
2. **Load device knowledge (30 seconds):** import the authored SVD; show register names, field positions, read/write enum values, and a read-to-clear status field with its source.
3. **Recover contexts (35 seconds):** select the ranked vector-table candidate, inspect mapped handler slots, and show which slots remain unresolved. In the symbolized demo, use **Interrupt setup** to show the NVIC API callsites and constant IRQ arguments, then open a candidate to inspect only the setup calls for its IRQ; state clearly that these callsites do not prove runtime enable state.
4. **Surface the scenario (35 seconds):** run analysis; filter to one peripheral and one cross-context candidate; open its evidence panel.
5. **Show the core idea (75 seconds):** display the conditional synchronized candidate timeline around the selected foreground gap; click each event/block to jump to its IDA EA; show mask state and the still-unknown priority/contract assumptions. Explain that the timeline orders contract-matched CFG events but does not prove runtime scheduling.
6. **Prove the tool can abstain (30 seconds):** switch to a safe fixture where the critical section or non-destructive register behavior removes the semantic conflict. Show “no witness under this model,” not “the firmware is safe.”
7. **Close (15 seconds):** export evidence JSON and point to the reproducible fixture and limitation section.

The authored fixture now pairs an ordinary full-word assignment conflict (`SIMUART.CONFIG`) with disjoint W1C acknowledgements (`SIMUART.EVENTS`) alongside its destructive-status and interrupt-masking examples. IRQScope's source model compares exact full-width constant writes for both cases. This expected story has not been confirmed by running the plugin in IDA; safe-versus-unsafe proof comparison remains unimplemented. The demo must be updated to match shipped code; never animate an unimplemented feature as if it ran.

The [local evaluation matrix](evaluation.md) tracks measured checks separately from IDA-only claims. It deliberately records no firmware recall or false-positive metric until the actual IDA fixture matrix has been run.

## Benchmark that signals serious engineering

The fixture suite should be a compact adversarial ladder, not a pile of unrelated vulnerable snippets:

| Fixture pair | Unsafe case | Safe/lookalike control |
|---|---|---|
| Read side effect | Handler reads a status field that clears state during foreground poll | Same access on a non-destructive status field |
| W1C semantics | Handler clears a pending bit while foreground updates a neighboring control bit | Disjoint field masks proven to commute |
| Interrupt masking | Relevant configurable IRQ can preempt in the window | Mask held across the whole operation and restored correctly |
| Priority edge | Lower-priority handler cannot preempt active context | Higher-priority handler remains eligible under BASEPRI |
| Path feasibility | Apparent event sequence lies on mutually exclusive branches | Feasible sequence reaches both accesses |
| Helper indirection | MMIO address passed through a small helper | Similar constant is only logged as data, not dereferenced |
| DMA ownership | Completion interrupt races with buffer reuse under a declared DMA contract | Ownership transfers after completion acknowledgement |
| Bad metadata | Incorrect SVD side effect would create a false finding | UI exposes the SVD assumption and override |

Each fixture needs an expected analysis tier, assumptions, and acceptable abstention result. Publish both false positives and missed cases. The most persuasive result is a measured reduction in analyst effort while preserving traceability, not a high raw alert count.

## Submission release checklist

The contest required the plugin to be available from Hex-Rays' official plugin repository before completing the 2026 contest form. That deadline has passed; ask Hex-Rays whether a late entry can be accepted before preparing a contest submission. For an ordinary public release, the HCLI community indexer discovers public GitHub repositories with valid `ida-plugin.json` metadata and indexes their GitHub Releases automatically. A manual request is a fallback if an otherwise valid release is not discovered. HCLI ZIP lint verifies archive structure and metadata but does not verify the plugin in IDA. Release v0.1.0 is published with an explicit warning that IDA runtime behavior is unverified. Its official plugin indexing and all IDA host checks remain open. For a future validated release, use this checklist:

1. Confirm the public repository exists, keep the submitter-provided author metadata in the manifest, and verify the MIT license.
2. Pin supported IDA versions to those actually exercised, including the current latest version.
3. Build the deterministic source package with `python tools/package_release.py --github-repository <url> --author <name> --author-email <email>` and validate the archive with `hcli plugin lint`.
4. Install it into a clean supported IDA build, analyze both fixtures, record misses and environment versions, and capture the actual UI.
5. Create a semantic version tag and GitHub release using the validated archive; attach the HCLI-linted ZIP to the release. **For v0.1.0 this was done without IDA host validation at the user's direction, so the release is experimental.**
6. Check the community index data and plugin search after the daily indexing run. If the release is valid but absent, confirm it is not on the ignored-URL list, then request inclusion in the indexer's known-repositories list. **For v0.1.0 this check is pending.**
7. For a future contest, submit only after the plugin is publicly available in the official repository and only within that contest's published window (or after written late-entry acceptance). Keep the release, repository, and contest links with the observed fixture results.

The 2026 contest deadline was November 30, 2026. The project can still be developed and published for community use, but contest participation now depends on an explicit exception or a future contest.

## Sources

- [IDA Plugin Contest requirements and examples](https://hex-rays.com/plugin-contest)
- [HCLI packaging format and manifest requirements](https://hcli.docs.hex-rays.com/reference/plugin-packaging-and-format/)
- [HCLI guide to publishing an existing plugin](https://hcli.docs.hex-rays.com/reference/packaging-your-existing-plugin/)
- [HCLI plugin-repository architecture and index](https://hcli.docs.hex-rays.com/reference/plugin-repository-architecture/)
- [PASan research](https://www.usenix.org/system/files/sec21fall-kim.pdf)
- [IEmu research](https://www.sciencedirect.com/science/article/pii/S1383762124001747)
