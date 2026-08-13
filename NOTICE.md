# Attribution and scope

## What this project is

`solve-score` is an **independent, clean-room implementation** of a publicly documented scoring
rubric. It is a work of software, licensed MIT OR Apache-2.0, written from the published
specification and its reference calculator.

## What it implements

> SOLVE: Scoring Obstacle Levels in Vulnerabilities & Exploits (Version 0.5)
> © 2025 by Pattern Labs Tech Inc. (now [Irregular](https://www.irregular.com/))
> Licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)

Specification, reference calculator, and validation data:
<https://www.irregular.com/publications/introducing-solve>

## Not affiliated, not endorsed

This project is **not affiliated with, sponsored by, or endorsed by** Irregular or Pattern Labs
Tech Inc. No relationship with those organisations is claimed or implied. "Irregular", "Pattern
Labs", and "SOLVE" are used **nominatively** — to identify the specification being implemented —
and any trademarks remain the property of their respective owners.

A score produced by this crate is **not** an assessment by Irregular, and must not be presented
as one. Irregular's own benchmarks (Atomic Tasks, CyScenarioBench, FrontierCyber) are not
public and are **not** implemented here; this crate covers only the published SOLVE rubric.

## On the CC BY-SA 4.0 licence of the specification

Copyright protects expression, not methods, procedures, or mathematical formulas
(17 U.S.C. § 102(b)). This crate reimplements SOLVE's *arithmetic* and *structure*, which are
uncopyrightable subject matter, and does not reproduce the specification's prose.

Textual overlap with the specification was measured and is confined to:

- the attribution notice above, reproduced verbatim **because CC BY-SA requires it**;
- a `tiktoken` API invocation, reproduced so users can compute code length identically;
- mathematical notation for the `maxplus` identities.

No rubric prose is reproduced. Scale anchors and taxonomy entries are independently worded.
CWE identifiers and names originate with MITRE, not with the specification.

The specification's own text remains under CC BY-SA 4.0 and is not relicensed by this project.
Readers who want the rubric itself should go to the source linked above.

## On the divergences this project documents

SOLVE v0.5 is an explicitly provisional draft — it is numbered 0.5, and closes with a section
titled "Open points for improvement" in which the authors list known gaps and invite refinement.
The two divergences documented in the README are offered in that spirit: as reproducible findings
about a draft that invites them, not as criticism of a finished product.

Both are independently verifiable from the published materials, and both are covered by tests in
this repository.
