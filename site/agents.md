# Try Probatio locally

An independent assessor commits to a held-back answer key, grades a submission blind and signs a time-limited, low-stakes credential.

- Source: https://github.com/WillBeebe/probatio
- Collection: https://catena.fyi (Catena, infrastructure for verifiable multi-agent cooperation)

## Get Probatio

Use Git and Go 1.26 or newer. Probatio uses only the standard library.

```sh
git clone https://github.com/WillBeebe/probatio.git
cd probatio
```

## Run the demo

The demo works offline with no flags and prints one `agent-report/v1` object.

```sh
go run ./cmd/probatio demo
```

## Verify a credential

After committing a suite and issuing a credential, verify it with the independently pinned public key. The README walks through the suite, answer key and submission files.

This step needs a key, a committed suite and an issued credential. Create them first: https://github.com/WillBeebe/probatio#non-demo-cli-workflow

```sh
go run ./cmd/probatio verify \
  --key "$WORK/assessor.pub.pem" \
  --credential "$WORK/credential.json" \
  --subject "agent-worker-01" \
  --suite "$WORK/suite.committed.json" \
  --context "staging-task-routing" \
  --min-score 2 \
  --now "2026-12-13T22:00:00Z" \
  --report
```

## Limits

Credentials are low-stakes and time-limited. Do not use them for safety-critical, medical, legal, financial or autonomous authorization decisions.
