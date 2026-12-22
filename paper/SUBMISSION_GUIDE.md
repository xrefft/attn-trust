# arXiv Submission Guide — ATNP/0.1 Preprint

This guide provides exact, step-by-step instructions for submitting the **ATNP/0.1** preprint to [arXiv.org](https://arxiv.org/).

---

## 1. Recommended arXiv Metadata

- **Primary Category:** `cs.CR` (Cryptography and Security)
- **Cross-List Categories:**
  - `cs.MA` (Multiagent Systems)
  - `cs.DC` (Distributed, Parallel, and Cluster Computing)
- **Title:**
  `Attention Is Trust: ATNP/0.1 — A Cold-Root, Quota-Bounded, Contradiction-Preserving Trust Protocol for Autonomous Agents`
- **Authors:**
  `Attention-as-Trust Contributors` *(replace or expand with individual author names as desired before submission)*
- **Comments:**
  `9 pages, 4 tables. Reference Go 1.27 implementation, RFC specifications (ATNP-0001..0005), Protobuf v3, JSON Schemas, golden test vectors, and zero-dependency Python 3 conformance verifier available at https://github.com/xrefft/attn-trust (MIT License).`
- **License:**
  `CC BY 4.0` (recommended for open-access protocols) or `arXiv.org perpetual, non-exclusive license`

---

## 2. Plain-Text Abstract (Ready to Paste into arXiv Web Form)

```text
Autonomous agents increasingly collaborate, verify claims, and allocate scarce human and computational resources across organizational boundaries. Yet existing coordination systems rely either on centralized platforms that can silence dissent and lock in reputation, or on global token-weighted ledgers that conflate raw capital with domain judgment. We present ATNP/0.1 (Attention-as-Trust Network Protocol), an open, language-agnostic peer-to-peer protocol for decentralized goodwill, verifiable work history, permissionless adversarial challenges, and bounded attention allocation -- with zero central database and zero global trust score. Grounded in the thesis that code is cheap in the era of AI-assisted engineering and reverse engineering, whereas open, verifiable protocols are the durable moat, ATNP/0.1 specifies: (1) a five-object domain model with deterministic canonical JSON (ATNP-JCS), SHA-384 content addressing, and domain-separated signatures; (2) a two-tier Cold-Root -> DelegationSession -> Hot Node custody model enforcing zero online root-mnemonic residency and temporal revocation boundaries (signed_at < effective_at) that preserve pre-compromise goodwill alongside NIST FIPS 203 ML-KEM-768 and algorithm-agile post-quantum signature slots; (3) hard dual-cap daily outbound propagation quotas conserved across push, pull-responder, and multicast deliveries; and (4) contradiction-preserving local vector pre-screening that collapses Sybil paraphrases while forbidding the silent merging of opposite-polarity counterexamples. We validate ATNP/0.1 via a zero-dependency Go 1.27 reference implementation across 10 race-tested packages, 8 multi-node HTTP scenarios (including a 12-node Sybil flood), 7/7 live HTTP wire conformance checks, 15/15 deterministic golden test vectors, and 51/51 independent zero-dependency Python 3 cross-language verification checks. We conclude with an explicit catalog of honest limitations and falsifiable open hypotheses.
```

---

## 3. Source Bundle Contents (`atnp-v0.1.0-arxiv-source.tar.gz`)

The submission archive `paper/atnp-v0.1.0-arxiv-source.tar.gz` contains:
1. `atnp_paper.tex` — Standard `article` class (`11pt`, `a4paper`), strictly ASCII-clean, using only standard TeX Live packages (`amsmath`, `amssymb`, `booktabs`, `geometry`, `xcolor`, `listings`, `hyperref`).
2. `references.bib` — Complete BibTeX bibliography for all 18 cited works.

> **Note on BibTeX & `.bbl` for arXiv:** arXiv's AutoTeX compiles `.tex` with `pdflatex`. If your arXiv upload workflow requires a pre-compiled `atnp_paper.bbl` (which arXiv historically recommends when uploading `.bib` files), compile locally with:
> ```bash
> pdflatex atnp_paper.tex
> bibtex atnp_paper
> pdflatex atnp_paper.tex
> pdflatex atnp_paper.tex
> ```
> and include the generated `atnp_paper.bbl` alongside `atnp_paper.tex` in the `.tar.gz` archive (or upload to Overleaf, export "Submit to arXiv" `.zip` which automatically includes the `.bbl`).

---

## 4. Step-by-Step arXiv Upload Workflow

1. Sign in to [https://arxiv.org/submit](https://arxiv.org/submit) and click **Start New Submission**.
2. Verify author/affiliation and accept the arXiv license agreement.
3. Select **Computer Science (`cs`)**, Primary Category **`cs.CR`**, and add Cross-Lists **`cs.MA`** and **`cs.DC`**.
4. Upload `paper/atnp-v0.1.0-arxiv-source.tar.gz` (with `atnp_paper.bbl` added if AutoTeX prompts for a `.bbl` file).
5. Click **Process Files** and inspect the compiled PDF preview page by page:
   - Verify all 4 tables (`Table 1`–`Table 4`) fit cleanly within margins with zero overfull `\hbox` clipping.
   - Verify all 18 bibliography entries resolve cleanly (no `[?]` citations).
   - Verify hyperlinks (`hyperref`) to `https://github.com/xrefft/attn-trust` and section cross-references work.
6. Paste the Title, Authors, Plain-Text Abstract (Section 2 above), and Comments into the metadata form.
7. Review the final preview and click **Submit Article**.

---

## 5. Pre-Submission Checklist

- [x] Uses standard `\documentclass[11pt,a4paper]{article}` with zero exotic packages (`amsmath, amssymb, booktabs, geometry, xcolor, listings, hyperref` only).
- [x] Pure ASCII `.tex` and `.bib` (zero raw CJK or unsupported Unicode glyphs that break `pdflatex`).
- [x] Every `\cite{...}` key in `atnp_paper.tex` matches an entry in `references.bib`.
- [x] All verified metrics match the repository (`10` Go 1.27 packages passing `-race`, `8` real HTTP scenarios, `7/7` live conformance checks, `15/15` golden vectors, `51/51` Python 3 cross-language checks).
- [x] Honest limitations and falsifiable open hypotheses clearly documented in Section 8.
- [x] Artifact availability links to `https://github.com/xrefft/attn-trust` (MIT License).
- [ ] Replace `Attention-as-Trust Contributors` with final legal/preferred author list if submitting under personal names.
- [ ] Run `pdflatex` + `bibtex` (or Overleaf) to visually inspect the rendered PDF and bundle `atnp_paper.bbl` if required by AutoTeX.
