# Plain-Model Quantum Copy-Protection for Point Functions, Arbitrary Polynomial Payloads, and Public Compute-and-Compare Programs without iO or Random Oracles

Qian Peng and Peiwei Wu  
Release 1.0.0, January 1, 2027

[Repository](https://github.com/zxcipo753/plain-model-quantum-copy-protection-point-functions-compute-and-compare) · [Manuscript](main.tex) · [Citation](CITATION.cff) · [License](LICENSE)

## What the paper proves

The referee gives one quantum program to a splitter, then asks two separated receivers to evaluate it. Both answers must be correct. For identical and independent fair challenges, the joint winning probability is at most one half plus a negligible term, even for computationally unbounded quantum pirates. A fresh question is sampled from the target law. The referee scores the true answer on an accidental hit.

| Result | Scope | Location |
| --- | --- | --- |
| Point functions | No computational assumption. The bit program uses a cubic target min-entropy threshold. Hits are exact and the error at a fixed input is at most 2⁻ⁿ + 2⁻ʰ. | Sections 1–5, equations (1)–(18) |
| Adaptive honest reuse | Polynomial-modulus decisional LWE bounds the chance of a collision on an efficient caller’s ideal query history. | Section 6, equations (19)–(20) |
| Polynomial-length payloads | Two public slots hold the message-dependent data. For polynomial input length in n the threshold is O(n³ log² n), independent of payload length. Evaluation security remains statistical. The separate decision and joint recovery results for masked messages use LWE. | Section 7, equations (21)–(23) |
| Public compute-and-compare | The hidden comparison value follows the output law of the public circuit. Hit preimages and fresh inputs must match that law. | Section 8 |
| Single-decryptor encryption | A necessary condition for immediately testable decryptors with publicly preparable conditional averages. | Section 9, equations (24)–(28) |

In the payload recovery game both receivers learn the true point after separation. Negligible joint recovery holds for an independent uniform message of superlogarithmic length. The security results concern one issued program. They do not cover multiple issued copies, unmatched challenge laws, or arbitrary interference with the program during honest reuse.

## Run the finite checks

From this directory, run the following command with Python 3.9 or later.

```sh
OMP_NUM_THREADS=1 python3 -I -B -W error verify.py
```

The script uses only the Python standard library. It takes no arguments, reads no data files, makes no network requests and uses no random draws. A successful run exits with status 0 and ends with the following line.

```text
PASS 8/8 exact finite checks (no asymptotic security claim)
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
| `check_recovery_and_messages` | Joint recovery, message dimension factors and centered trace moments |

These are exact integer and rational calculations on selected finite instances. They do not establish asymptotic security, quantify over all quantum strategies or certify LWE hardness. The proofs and the precise computational assumption appear in the manuscript.

## Source and attribution

`main.tex` contains the proofs and bibliography. It uses the standard article class, Latin Modern fonts, AMS mathematics, booktabs, geometry, microtype and hyperref. It requires no external figures, data files or bibliography processor.

Use [CITATION.cff](CITATION.cff) for citation metadata. The archive metadata are in [.zenodo.json](.zenodo.json). The manuscript and verification software are distributed under [Creative Commons Attribution 4.0 International](LICENSE).

Correspondence may be sent to [Qian Peng](mailto:qianpeng@student.unimelb.edu.au).
