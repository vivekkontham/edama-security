# Image trust and cloud report imports

## Release process

The Risk Register includes **Signing keys**, **Image signing**, and **Cloud reports**. Only administrators can generate keys and publish signatures. Risk reviewers can accept a risk. Administrator confirmation is separate so that the passphrase never needs to be stored by a scheduler. An administrator can also be a reviewer. This is not enforced two-person approval.

1. Use the current application build with the pinned Cosign binary. Set EDAMA_SIGNING_REPOSITORIES to a comma-separated list of exact repositories, for example registry.example.org/team/payments. Empty disables publication. The container must have trusted TLS and permission to read the image and upload its signature. For Compose the optional compose.signing.yaml override mounts the file specified by EDAMA_REGISTRY_CONFIG_FILE at /run/edama-registry/config.json read-only. Use a dedicated configuration with repository-limited credentials. Do not mount your entire home directory. The Kubernetes API manifest uses an optional Secret named edama-signing-registry containing the .dockerconfigjson key.
2. Use HTTPS or local development on localhost. In **Signing keys**, re-enter the administrator password and set a separate signing passphrase with at least 16 characters. The encrypted Cosign private key stays in the API signing volume. The public PEM and Kubernetes policy are downloadable. No private-key download or overwrite endpoint exists. Store the passphrase in a password manager. Back up the encrypted volume separately from the database. Verify the public PEM file fingerprint out of band.
3. The stored assessment and its completed container report must agree on a reference of the form registry.example.org/team/payments@sha256: followed by 64 lowercase hex digits. The container result must be successful, without reported errors and with exit code zero. Existing tag-only records are ineligible. Edama does not resolve the current tag and assume it is what was reviewed.
4. Review the risk and explicitly save ACCEPTED. APPROVED, recommended treatments, and old saved decisions without a bound approval do not authorize signing. Administrators see a confirmation dialog on acceptance. A separate administrator can reopen Image signing on the selected assessment. Check the entire digest and enter both secrets. An unchanged accepted record returns its existing publication receipt on repeat submission.
5. The backend signs that digest, adds an edama.approval annotation, and verifies it against the registry before recording a receipt. The approval covers the workspace, report and dossier. A new review, changed report or recalculation requires fresh acceptance. A publication timeout may leave a remote signature without a receipt. Inspect the registry before retrying.

## Kubernetes admission

Install and operate the [Sigstore policy-controller](https://docs.sigstore.dev/policy-controller/overview/) separately. Download edama-policy.json and edama.pub from the key panel. The ClusterImagePolicy applies to **all images** in namespaces subject to that controller. Review other matching policies, registry pull credentials and the admission webhook failure policy. Ensure every required sidecar and init image is covered before opting in. Avoid applying a blanket policy to existing production namespaces without testing.

For an isolated test cluster with the controller already installed, review the policy using server-side dry run first.

    kubectl apply --dry-run=server -f edama-policy.json

After cluster-owner review, apply the policy in that test cluster and opt a dedicated test namespace into admission.

    kubectl apply -f edama-policy.json
    kubectl label namespace edama-test policy.sigstore.dev/include=true

Use a digest-pinned Pod in that namespace. Confirm a trusted signed digest is admitted and an unsigned digest and wrong-key signature are denied. The controller checks the key, not Edama's live risk database. Kubernetes admission does not terminate a running Pod. Rejection after signing does not revoke signatures. Plan revocation and rotation with your registry and cluster administrator.

## Running Pod audit

The supplied read-only audit requires Python 3 and Cosign 3.1.7 on the operator workstation. It checks regular, init and ephemeral container references, looks for an exact match between the pinned digest and runtime image ID and requires an Edama approval annotation on a verified signature.

    kubectl get pod example -n edama-test -o json | python3 verify_running_pod.py --key edama.pub

An unpinned reference, missing status, different manifest or configuration ID, tool failure or missing signature returns nonzero. Multi-platform indexes and runtime-specific image IDs can cause inconclusive results. UNVERIFIED does not by itself establish tampering. This is a point-in-time audit, not a live kernel monitor or continuous enforcement.

## Security and limits

- Cosign 3.1.7 uses its legacy key-signature compatibility flags to avoid sending private registry references to public transparency services. Key verification remains required. No transparency-log inclusion proof is checked. Re-test compatibility before upgrading Cosign or policy-controller.
- Keep separate keys per trust domain. The current application uses one local encrypted key per workspace. There is no built-in HSM, recovery, automatic rotation, or signature revocation. The existing Compose application has Docker socket access. A compromised host or API can expose credentials or key material. Use an isolated signer or KMS before trusting this architecture for high-assurance releases.
- The server holds a database transaction through signing and verification. SQLite writes can wait on a slow registry. Receipts do not prove the signature still exists. Protect registry permissions and enforce TLS at the deployment boundary.
- The isolated verification used a throwaway registry, temporary keys, a synthetic OCI image and synthetic Pod status. It did not touch production registries, a real cluster or an existing key.

## Defensive reports

Administrators and security engineers can upload SARIF 2.1.0 with results, or ASFF 2018-10-08 as one finding, an array or a Findings wrapper. Maximum size is 5 MiB and 20,000 records. Counts are per result, not per unique resource. SARIF error/warning/note/none map to high/medium/low/informational. Missing level is unknown. ASFF uses Severity.Label and Compliance.Status. Archived or suppressed entries are included if present. This is summary parsing, not full standards validation.

Files are parsed in memory. Only encrypted aggregate data, importer ID, timestamp and a deduplication identifier are stored. Remove sensitive data before uploading. The importer displays the user's last 20 distinct summaries. It does not call the source toolkit or execute embedded content. Imports never authorize image signing.
