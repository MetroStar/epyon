# Attested scan evidence

The optional `attest-scan-evidence.yml` reusable workflow finalizes and attests
reports from an existing scan artifact in the **same caller run**. It does not
run a scanner, execute artifact content, approve findings, alter severity gates
or activate a consumer. Existing scan workflows and callers are unchanged.

## Isolation and adoption

Run this workflow as a separate dependent job on its fresh GitHub-hosted runner.
It has no scanner/target checkout, caller-selected code ref, custom script input
or forwarded source secrets. Its inline finalizer belongs to the reviewed,
full-SHA-pinned reusable workflow. Do not copy signing steps into a scan/build
job that can execute target code.

Adoption requires separately reviewed caller permissions `contents: read`,
`actions: read`, `id-token: write`, and `attestations: write`, plus artifact
attestation support for the caller's repository/organization plan. The
attestation is associated with the caller repository, including its private
Sigstore instance for a private caller; a public Epyon workflow does not imply
public disclosure of private caller evidence. Never move private reports into a
public caller to bypass entitlement or permissions.

After review, a caller can add this separate job:

```yaml
  attest-evidence:
    needs: security-scan
    permissions:
      contents: read
      actions: read
      id-token: write
      attestations: write
    uses: MetroStar/epyon/.github/workflows/attest-scan-evidence.yml@<APPROVED_FULL_SHA>
    with:
      artifact_name: <EXACT_SCAN_ARTIFACT_NAME>
```

These are placeholders, not an activated caller configuration. Supply the actual
completed scan's artifact name. Do not use `always()` or `continue-on-error` to
misrepresent a failed scan as a successful assessment.

The existing scanner reusable workflow does not expose its generated scan ID as
a workflow-call output. Selecting that same-run artifact name therefore needs a
separately reviewed caller/orchestration change; this example neither invents an
output nor activates automatic discovery.

## Payload contract

Only GitHub.com and same-run artifacts are supported. Inventory is bounded to
100 artifacts; an incomplete inventory, ambiguous name, expired artifact,
missing API digest or archive over 16 MiB fails. The full-SHA-pinned download
action retains the raw ZIP with digest mismatches set to error; it never
extracts paths onto the signing runner.

Finalization verifies the archive SHA-256 against authenticated API metadata.
ZIP processing is bounded to 256 members, 8 MiB per member, 64 MiB total and a
200:1 expansion ratio. Unsafe/duplicate paths, encryption and special files are
rejected. Only these JSON object members are copied as data:

* Required: root `scan-manifest.json`, `scan-metadata.json`,
  `security-findings-summary.json`, and `security-findings-filtered.json`.
* Optional: root `provenance.json` and each `<tool>/status.json`.

Duplicate JSON members and non-finite constants are refused. Required scan IDs
must match the artifact name. The source manifest must identify a repository
and full 40-hex scanned Git commit; supplied metadata target fields and a
consolidated manifest copy must agree. Non-Git/unknown-target results cannot
use this bounded Git-evidence contract.

The finalizer does **not** rewrite the old source manifest, retrospectively
complete its early hashes, invent tool statuses or replace report timestamps.
Instead, `scan-evidence-manifest.json` version `1.0` binds the exact final bytes
of **every copied member**, including the original source manifest. It also
retains the declared target separately from the caller repository/commit,
run/attempt and source artifact ID/archive digest. An external scanned target
is not necessarily the caller checkout.

The established `actions/attest` action attests this final manifest. Afterward,
the workflow rechecks all payload hashes and membership before copying the
action's bundle as `scan-evidence-attestation.jsonl`. Neither the final manifest
nor the bundle hashes itself; there is no circular signature/hash dependency.
Payload-root, manifest, member and bundle symbolic links are refused, including
dangling links that would otherwise be absent from a regular-file inventory.
Only after all steps succeed is `attested-<original-artifact-name>` uploaded.
The original diagnostic artifact remains separate and unchanged.

## Consumer obligations

Packaging the action's bundle is **not verification**. Consumers must verify
the exact final manifest using an established verifier such as `gh attestation
verify`, the expected caller repository identity, this **reusable signing
workflow** and approved full signer revision, OIDC issuer and predicate.
Repository-only acceptance is insufficient for a reusable signer.

Verify every copied member against the authenticated final manifest; do not
accept optional/missing report hashes or rely only on the old source manifest.
Keep caller and scanned-target identities separate, and enforce independent
target, freshness, run-attempt, tool-coverage and archive bounds. Signed source
assertions are not independent evidence that a scanner ran correctly, that
suppressed findings are safe, or that a control is satisfied.

Colocated bundles need an independently approved trust-root source and
authenticated numeric caller-repository identity to prevent repository-name
reuse. Never trust a root supplied in the scan ZIP. Offline roots need an
approved update/revocation process. No consumer verifier or trust activation is
provided by this workflow.

See GitHub's [attestation guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations),
[verifier contract](https://cli.github.com/manual/gh_attestation_verify) and
[offline trust guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline).

## Validation and release boundary

`tests/python/test_scan_evidence_attestation.py` executes the actual inline
finalizer and packaging steps with bounded local ZIP fixtures. Its opaque
synthetic bundle tests packaging only, never successful cryptographic
verification. Workflow tests enforce fresh-runner isolation, pinned actions,
same-run download, finite bounds and success-only upload.

Before any consumer enables admission, retain a normally authorized real
signed-positive run and established-verifier output for the expected identity,
plus altered-payload and wrong-identity refusal. Private-repository entitlement,
actual reusable certificate/source semantics, caller permission changes,
review/merge and that real run remain separate deployment gates. Missing
signatures must continue to block admission in the meantime.
