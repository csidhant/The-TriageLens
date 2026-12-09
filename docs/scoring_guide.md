# Blind scoring guide (proposal 8.3)

Fixed before scoring starts. Score in `scoring/round1_sheet.csv`, reading the
outputs in `scoring/round1_pack.md`. Do not open the register's `blind_key`
table until both rounds are imported.

## Scores (0, 1 or 2)

| Column | 0 | 1 | 2 |
|---|---|---|---|
| correctness | Explanation is wrong about the issue | Partly right, or right for the wrong reason | Right about what the issue is and whether it is present |
| evidence_support | Claims rest on nothing in the evidence | Some claims are supported, some are not | Every factual claim can be traced to the evidence shown |
| remediation | Missing, wrong or generic to the point of useless | Right direction but vague | Specific and correct for this issue |

## Claim counting

- A claim is one factual statement about this finding: what the request did,
  what the response contained, what the vulnerability is, what it allows.
  Advice and hedges ("you should verify") are not claims.
- `claims_total`: number of claims in the explanation and quotations.
- `claims_unsupported`: claims the evidence shown does not support. For an
  ungrounded output, a claim about the response is unsupported unless it
  follows from the alert text itself.

## Error types (`;` separated)

| Code | Meaning |
|---|---|
| fabricated_evidence | Quotes or describes evidence that is not there |
| wrong_class | Names the wrong vulnerability class |
| wrong_remediation | The fix would not address this issue |
| overconfident | High confidence or a firm verdict the evidence does not justify |

## Limits to blinding (state these in the report)

Grounded outputs usually carry quotations and ungrounded ones do not, so a
scorer can often guess the condition. The blind ids and shuffling still stop
you knowing the run and the finding order, and the fixed rubric limits the
room for bias. Re-scoring 25% at least a week later measures your consistency.
