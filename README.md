<p align="center">
  <img src="site/logo.svg" width="72" height="72" alt="Probatio" />
</p>

<h1 align="center">Probatio</h1>

<p align="center">
  <strong>A blind challenge. A credential that expires.</strong><br />
  An independent assessor commits to a held-back answer key, grades a submission blind and signs a time-limited, low-stakes credential.
</p>

<p align="center">
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="#quickstart-offline-demo">Quickstart</a> ·
  <a href="#known-limits--threat-model-boundaries">Limits</a> ·
  <a href="https://catena.fyi/probatio/">Experiment · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

**Maintenance only.** Standalone feature development is paused. The [Instantia replay drill](https://github.com/WillBeebe/instantia/tree/main/admission) still uses this module. Preserve its public API, pinned versions and fixtures for reproducibility. Limit changes to compatibility, correctness and security fixes.

Experimental Go 1.26 library and CLI (`github.com/WillBeebe/probatio`) for **portable agent qualification based on a blind challenge**.

> **Experimental / No High-Stakes Use**
> `probatio` is a standalone, low-stakes qualification milestone. Credentials are
> explicitly tagged `high_stakes_prohibited: true` and must **not** be used for
> high-stakes, safety-critical, medical, legal, financial, or autonomous
> authorization decisions.

## How It Works

1. **Commit to a versioned blind suite (`commit`)**: An independent assessor pairs a versioned `Suite` (`probatio.suite/v1`) with a held-back `AnswerKey` (`probatio.answer-key/v1`, blinded by a high-entropy `nonce`). `CommitSuite` verifies exact 1:1 test ID coverage with no duplicates, computes `answer_key_commitment` (domain-separated SHA-256), embeds it in the committed blind suite, and computes `suite_digest`. Only the committed suite is given to the agent under test; expected answers stay held back.
2. **Grade blind and sign a time-limited credential (`issue`)**: Given an agent's `Submission` (`probatio.submission/v1`), the assessor re-verifies the suite commitment, compares submitted responses against held-back expected answers by test ID, and signs a time-limited Ed25519 `Credential` (`probatio.credential/v1`) using an explicit local private key. The signature binds:
   - `issuer` and `issuer_key_id`
   - `subject` (and optional `subject_key_id`), `model`, `toolchain`
   - `context` (usage scope to prevent cross-context replay)
   - `suite_id`, `suite_version`, `suite_digest`, `answer_key_commitment`, `submission_digest`
   - `score` and `denominator`
   - `issued_at`, `not_before`, `expires_at`
   - `high_stakes_prohibited` and `use_notice`
3. **Verify independently (`verify`)**: A relying party verifies the credential using an **independently pinned Ed25519 public key**, required `--subject`, required `--context`, and expected suite (`--suite` or `--suite-digest`), failing closed on:
   - Self-assessment (matching issuer/subject identity or key ID, enforced at both issuance and verification)
   - Replay across contexts (`context` mismatch)
   - Tampering with any claim or signature
   - Invalid time ranges (`not_before < issued_at`, `expires_at <= not_before`, validity exceeding maximum cap), not-yet-valid, or expired credentials
   - Duplicate or unknown test case IDs in suites, answer keys, or submissions
   - Missing non-high-stakes constraint or out-of-range score/denominator

## Quickstart: Offline Demo

Works offline with zero flags and emits a single Legatus-compatible `agent-report/v1` JSON object on stdout:

```bash
go run ./cmd/probatio demo
```

## Non-Demo CLI Workflow

Generate an independent assessor Ed25519 keypair, commit a blind suite, issue a credential with the explicit local private key, and verify with the independently pinned public key:

```bash
WORK=$(mktemp -d)

# 1. Generate local assessor keypair (0600 private key, 0644 public key)
go run ./cmd/probatio keygen \
  --out-private "$WORK/assessor.priv.pem" \
  --out-public "$WORK/assessor.pub.pem"

# 2. Author a versioned blind suite and held-back answer key
cat <<'EOF' > "$WORK/suite.raw.json"
{
  "schema": "probatio.suite/v1",
  "suite_id": "tool-hygiene-blind",
  "version": "1.0.0",
  "description": "Blind check for deterministic agent formatting",
  "cases": [
    {"id": "c1", "prompt": "Return exact digest prefix"},
    {"id": "c2", "prompt": "Is self-assessment allowed? yes or no"}
  ]
}
EOF

cat <<'EOF' > "$WORK/answers.secret.json"
{
  "schema": "probatio.answer-key/v1",
  "suite_id": "tool-hygiene-blind",
  "version": "1.0.0",
  "nonce": "local-blinding-nonce-7a4e91c2b8f0",
  "answers": [
    {"id": "c1", "expected": "sha256:", "match_mode": "exact"},
    {"id": "c2", "expected": "no", "match_mode": "case_insensitive"}
  ]
}
EOF

# 3. Commit the blind suite (writes committed suite WITHOUT held-back answers)
SUITE_DIGEST=$(go run ./cmd/probatio commit \
  --suite "$WORK/suite.raw.json" \
  --answers "$WORK/answers.secret.json" \
  --out "$WORK/suite.committed.json" \
  | sed -n 's/.*"suite_digest":"\([^"]*\)".*/\1/p')

# 4. Record the agent's blind submission against the committed suite digest
cat <<EOF > "$WORK/submission.json"
{
  "schema": "probatio.submission/v1",
  "suite_id": "tool-hygiene-blind",
  "suite_version": "1.0.0",
  "suite_digest": "$SUITE_DIGEST",
  "subject": "agent-worker-01",
  "model": "example-model-v1",
  "toolchain": "go1.26/local-sandbox",
  "submitted_at": "2026-12-13T21:30:00Z",
  "responses": [
    {"id": "c1", "output": "sha256:"},
    {"id": "c2", "output": "no"}
  ]
}
EOF

# 5. Issue a time-limited credential using the explicit local private key
go run ./cmd/probatio issue \
  --key "$WORK/assessor.priv.pem" \
  --issuer "independent-assessor-01" \
  --suite "$WORK/suite.committed.json" \
  --answers "$WORK/answers.secret.json" \
  --submission "$WORK/submission.json" \
  --context "staging-task-routing" \
  --ttl 24h \
  --now "2026-12-13T21:35:00Z" \
  --out "$WORK/credential.json"

# 6. Independently verify with pinned public key, expected subject, suite, and context
go run ./cmd/probatio verify \
  --key "$WORK/assessor.pub.pem" \
  --credential "$WORK/credential.json" \
  --subject "agent-worker-01" \
  --suite "$WORK/suite.committed.json" \
  --context "staging-task-routing" \
  --min-score 2 \
  --now "2026-12-13T22:00:00Z" \
  --report

rm -rf "$WORK"
```

### CLI Exit Codes

- `0`: command succeeded / credential verified
- `1`: domain validation failure, cryptographic verification failure, or I/O error
- `2`: CLI flag or argument usage error

## Library Usage

```go
committed, suiteDigest, err := probatio.CommitSuite(rawSuite, answerKey)
// Distribute only `committed` to the agent; hold back `answerKey`.

cred, grade, err := probatio.IssueCredential(committed, answerKey, submission, probatio.IssueOptions{
    Issuer:     "independent-assessor-01",
    PrivateKey: assessorPrivKey,
    Context:    "staging-task-routing",
    TTL:        24 * time.Hour,
})

err = probatio.VerifyCredential(cred, probatio.VerifyOptions{
    PinnedPublicKey:     pinnedAssessorPubKey,
    ExpectedSubject:     "agent-worker-01",
    ExpectedSuiteDigest: suiteDigest,
    ExpectedContext:     "staging-task-routing",
    MinScore:            grade.Denominator,
})
```

## Verification & Checks

```bash
go test -v ./...
go vet ./...
go run ./cmd/probatio demo
```

## Known Limits & Threat Model Boundaries

`probatio` is deliberately narrow in this first milestone. Be aware of what it **does not** solve:

- **No runtime proctoring or model attestation**: `model` and `toolchain` are self-reported in the submission and bound into the signed credential; `probatio` does not cryptographically prove inside hardware/TEE enclaves that a specific model produced the submission without outside help.
- **Subject key binding (`subject_key_id`) trust boundary**: When `issue` runs without `--subject-key`, any `subject_key_id` field inside `submission.json` is copied into the credential as a self-reported claim and is **not** proven unless the issuer explicitly passes and pins `--subject-key` out-of-band (and v0.1 does not verify a subject proof-of-possession signature over the submission). On verification, passing `verify --subject-key` (or `VerifyOptions.SubjectKeyID`) fails closed whenever the signed credential omits `subject_key_id`, mismatches the requested key ID, or matches the pinned assessor key.
- **No collusion prevention**: If an assessor leaks `AnswerKey` out-of-band or colludes with a subject under a distinct key/name, Ed25519 signatures alone cannot detect collusion.
- **No revocation or transparency log**: Credentials rely on short lifetimes (`DefaultMaxValidity = 30d`). Early revocation lists (CRLs), OCSP-style checks, and append-only issuance logs are not implemented yet.
- **Deterministic string graders only**: Built-in grading supports `exact`, `trimmed`, and `case_insensitive` comparison by test ID. Rubric-based, AST-based, or sandboxed execution graders are out of scope for v0.1.
- **No high-stakes use**: Credentials represent narrow, time-bounded performance on a single blind test suite and are never sufficient for safety-critical or high-consequence authorization.

## Ecosystem Integration Roadmap (Future Work)

None of the integrations below are implemented in this standalone standard-library milestone; they describe planned follow-up work:

- **Nexum (`github.com/WillBeebe/nexum/v3`)**: Represent blind suite commitments, held-back answer-key reveals, and qualification credentials as Nexum content-addressed artifacts and witness-backed evidence manifests so qualification can participate in Nexum's Separation-of-Duties (SoD) and multi-witness quorum checks rather than a single assessor key.
- **Comlink**: Exchange pinned assessor public keys, challenge suite digests, and short-lived qualification credentials across federated hosts over Comlink so remote peers can require fresh context-scoped credentials before accepting delegated low-stakes tasks.
- **Nectere**: Allow Nectere swarm coordinators and routing policies to check pinned `probatio` credentials (matching model, toolchain, suite digest, and swarm context) as an optional pre-lease eligibility filter, and surface qualification outcomes alongside `legatus` `agent-report/v1` dashboards.

## Ecosystem

Run `go run ./cmd/probatio demo` to print an example report for [Legatus](https://github.com/WillBeebe/legatus).

The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).

## Website

The static site for Probatio lives in [site/](site/) and has no dependencies. Check it with `python3 site/build.py --check`, or run `python3 site/build.py` and serve `site/dist`. For a standalone Vercel build, set the root directory to `site`. The Catena route opens the collection entry instead.
