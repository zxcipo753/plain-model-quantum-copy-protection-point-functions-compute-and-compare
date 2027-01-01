# Plain-Model Quantum Copy-Protection for Point Functions, Arbitrary Polynomial Payloads, and Public Compute-and-Compare Programs without iO or Random Oracles

Qian Peng (Corresponding author) & Peiwei Wu  
Release 1.0.1, January 1, 2027

[First release, v1.0.0](https://doi.org/10.5281/zenodo.25859761) · Version 1.0.1 corrects the defect hypothesis in Theorem 3, clarifies the computational and sampling assumptions, and expands the prior-work comparisons.

[Repository](https://github.com/zxcipo753/plain-model-quantum-copy-protection-point-functions-compute-and-compare) · [Manuscript](main.tex) · [Citation](CITATION.cff) · [License](LICENSE)

## What the paper proves

The referee gives one quantum program to a splitter, then asks two separated receivers to evaluate it. Both answers must be correct. For identical and independent fair challenges, the joint winning probability is at most one half plus a negligible term, even for computationally unbounded quantum pirates. A fresh question is sampled from the target law. The referee scores the true answer on an accidental hit.

| Result | Scope | Location |
| --- | --- | --- |
| Point functions | The bit program requires a cubic min-entropy threshold in every public context. Hits are exact and the error at a fixed input is at most 2⁻ⁿ + 2⁻ʰ. | Sections 1–5, equations (1)–(18) |
| Adaptive honest reuse | An efficient caller may retain quantum memory and use the public data. Its only program access is through the designated evaluator with classical queries and answers. LWE bounds the probability of a first distinct collision on the ideal history. | Sections 2.3 and 6, equations (19)–(20) |
| Polynomial-length payloads | Two public slots hold the message-dependent data. For polynomial input length in n the threshold is O(n³ log² n), independent of payload length. Evaluation security remains statistical. The separate decision and joint recovery results for masked messages use LWE. | Section 7, equations (21)–(23) |
| Public compute-and-compare | The target follows the circuit’s output law. The joint preimage law given the output and public context must be fixed independently of the branch, decision bit, hidden payload and protection coins. Independent inputs require independent conditional samples on a double hit. | Section 8, Proposition 1 |
| Single-decryptor encryption | In Theorem 3 and (26), every view must have a positive semidefinite defect $\Delta_V \succeq 0$. Only the trace bound is averaged. The record corollary requires an efficient public reader and public simulation at a permitted list length. | Section 9, equations (24)–(28) |

**Masked decision and recovery.** The splitter and both receivers must be polynomial-size quantum circuits under §6.1, with polynomial-length classical advice and efficiently preparable auxiliary quantum states. Both receivers learn the point after separation. For an independent uniform payload of superlogarithmic length, joint recovery is negligible. Evaluation and the direct-storage comparisons allow arbitrary finite-dimensional strategies.

**Challenge laws.** In the biased extension both hit indicators have marginal probability $p$. The pair is independent of the target, alternatives, public maps, program and strategy given the context. On a double miss, the alternatives may be shared or independent, including an independent mixture of these cases. The leading bound is $\max(p,1-p)$. The results concern a single issued program and matched laws. Honest reuse excludes arbitrary tampering.

## Run the finite checks

From this directory, run the following command with Python 3.9 or later.

```sh
OMP_NUM_THREADS=1 python3 -I -B -W error verify.py
```

The script uses only the Python standard library. It takes no arguments, reads no data files, makes no network requests and uses no random draws. A successful run exits with status 0 and ends with the following line.

```text
PASS 9/9 exact finite checks (no asymptotic security claim)
```

| Check | Finite calculation |
| --- | --- |
| `check_parameters` | Register lengths, decay estimates, sampling bounds and filtering inequalities |
| `check_modular` | Modular differences, subset-sum decryption, affine fibers and conditional extraction |
| `check_quantum` | Polynomial translations, completeness, decoding probabilities and covariance |
| `check_pair_change` | Binary coordinate change, phase correction and isometry factorization |
| `check_choi_games` | Joint scores, noncommuting effects, product bounds and disagreement inequalities |
| `check_layer_inverse` | Tridiagonal powers, inverse blocks and Schur complements |
| `check_hybrids` | Product distances, challenge mixtures, stream comparisons, masking and rational sampling |
| `check_domination` | Signed-trace counterexample and positive, noncommuting defect in (26) |
| `check_recovery_and_messages` | Biased and uniform ternary recovery, message dimension factors and centered trace moments |

These are exact integer and rational calculations on selected finite instances. They do not establish asymptotic security, quantify over all quantum strategies or certify LWE hardness. The proofs and the precise computational assumption appear in the manuscript.

## Source and attribution

`main.tex` contains the proofs and bibliography. It uses the standard article class, Latin Modern fonts, AMS mathematics, booktabs, geometry, microtype and hyperref. It requires no external figures, data files or bibliography processor. Section 1.3 compares the security games. The local proofs identify the ingredients shared with [Peng and Wu, v1.0.0, December 31, 2026](https://doi.org/10.5281/zenodo.25834734).

Use [CITATION.cff](CITATION.cff) for citation metadata. The archive metadata are in [.zenodo.json](.zenodo.json). The manuscript and verification software are distributed under [Creative Commons Attribution 4.0 International](LICENSE).

Correspondence may be sent to [Qian Peng](mailto:qianpeng@student.unimelb.edu.au).
