package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/probatio"
)

func TestCLIDemoOutputSchema(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("demo exited %d, stderr=%q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr from demo, got %q", stderr.String())
	}

	trimmed := strings.TrimSpace(stdout.String())
	if strings.Contains(trimmed, "\n") {
		t.Fatalf("expected single JSON object on stdout, got multiple lines: %q", trimmed)
	}

	var envelope struct {
		Schema  string                 `json:"schema"`
		Project string                 `json:"project"`
		Status  string                 `json:"status"`
		Summary string                 `json:"summary"`
		Result  map[string]interface{} `json:"result"`
	}
	if err := json.Unmarshal([]byte(trimmed), &envelope); err != nil {
		t.Fatalf("demo stdout is not valid JSON: %v\nraw=%q", err, trimmed)
	}
	if envelope.Schema != "agent-report/v1" {
		t.Fatalf("schema = %q, want agent-report/v1", envelope.Schema)
	}
	if envelope.Project != "probatio" {
		t.Fatalf("project = %q, want probatio", envelope.Project)
	}
	if envelope.Status != "ok" {
		t.Fatalf("status = %q, want ok", envelope.Status)
	}
	if strings.TrimSpace(envelope.Summary) == "" {
		t.Fatalf("summary must not be empty")
	}
	if envelope.Result["verified"] != true {
		t.Fatalf("expected verified=true in result, got %v", envelope.Result["verified"])
	}

	// Extra arguments to demo must fail with exitUsage.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"demo", "unexpected"}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("demo with extra args exited %d, want %d", code, exitUsage)
	}
}

func TestCLIKeygenCommitIssueVerifyEndToEndAndFailures(t *testing.T) {
	tmp := t.TempDir()
	privPath := filepath.Join(tmp, "assessor.priv.pem")
	pubPath := filepath.Join(tmp, "assessor.pub.pem")
	otherPrivPath := filepath.Join(tmp, "other.priv.pem")
	otherPubPath := filepath.Join(tmp, "other.pub.pem")

	// 1. Keygen assessor and a second unrelated keypair.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"keygen", "--out-private", privPath, "--out-public", pubPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("keygen failed (%d): %s", code, stderr.String())
	}
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("private key mode = %o, want 0600", perm)
	}
	// Refuses overwrite without --force.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--out-private", privPath, "--out-public", pubPath}, &stdout, &stderr); code != exitError {
		t.Fatalf("expected overwrite refusal exit %d, got %d", exitError, code)
	}
	// Generate second keypair for wrong-key negative check.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--out-private", otherPrivPath, "--out-public", otherPubPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("keygen other failed (%d): %s", code, stderr.String())
	}

	// 2. Write uncommitted suite and held-back answer key, then commit.
	rawSuitePath := filepath.Join(tmp, "suite.raw.json")
	answersPath := filepath.Join(tmp, "answers.secret.json")
	committedPath := filepath.Join(tmp, "suite.committed.json")

	rawSuite := probatio.Suite{
		Schema:      probatio.SuiteSchema,
		SuiteID:     "cli-blind-suite",
		Version:     "2.0.0",
		Description: "CLI end-to-end test suite",
		Cases: []probatio.ChallengeCase{
			{ID: "c1", Prompt: "Q1"},
			{ID: "c2", Prompt: "Q2"},
		},
	}
	answers := probatio.AnswerKey{
		Schema:  probatio.AnswerKeySchema,
		SuiteID: "cli-blind-suite",
		Version: "2.0.0",
		Nonce:   "cli-blinding-nonce-abcdef0123456789",
		Answers: []probatio.ExpectedAnswer{
			{ID: "c1", Expected: "yes", MatchMode: probatio.MatchModeCaseInsensitive},
			{ID: "c2", Expected: "42", MatchMode: probatio.MatchModeExact},
		},
	}
	writeJSONFile(t, rawSuitePath, rawSuite)
	writeJSONFile(t, answersPath, answers)

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"commit", "--suite", rawSuitePath, "--answers", answersPath, "--out", committedPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("commit failed (%d): %s", code, stderr.String())
	}
	var commitOut struct {
		SuiteDigest string `json:"suite_digest"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &commitOut); err != nil {
		t.Fatalf("decode commit output: %v", err)
	}
	if !strings.HasPrefix(commitOut.SuiteDigest, "sha256:") {
		t.Fatalf("unexpected suite_digest: %q", commitOut.SuiteDigest)
	}

	// 3. Create agent submission and issue credential with explicit local key.
	now := time.Date(2026, 12, 13, 21, 30, 0, 0, time.UTC)
	subPath := filepath.Join(tmp, "submission.json")
	credPath := filepath.Join(tmp, "credential.json")
	sub := probatio.Submission{
		Schema:       probatio.SubmissionSchema,
		SuiteID:      "cli-blind-suite",
		SuiteVersion: "2.0.0",
		SuiteDigest:  commitOut.SuiteDigest,
		Subject:      "agent-delta",
		Model:        "example-model-2",
		Toolchain:    "go1.26/cli-harness",
		SubmittedAt:  now,
		Responses: []probatio.SubmissionResponse{
			{ID: "c1", Output: "YES"},
			{ID: "c2", Output: "42"},
		},
	}
	writeJSONFile(t, subPath, sub)

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"issue",
		"--key", privPath,
		"--issuer", "assessor-lab-1",
		"--suite", committedPath,
		"--answers", answersPath,
		"--submission", subPath,
		"--context", "local-review",
		"--ttl", "4h",
		"--now", now.Format(time.RFC3339),
		"--out", credPath,
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("issue failed (%d): %s", code, stderr.String())
	}

	// 4. Positive verify using independently pinned key, subject, suite, and context (with --report).
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", pubPath,
		"--credential", credPath,
		"--subject", "agent-delta",
		"--suite", committedPath,
		"--context", "local-review",
		"--min-score", "2",
		"--now", now.Add(time.Hour).Format(time.RFC3339),
		"--report",
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("verify failed (%d): %s", code, stderr.String())
	}
	var report probatio.AgentReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode verify --report: %v", err)
	}
	if report.Schema != probatio.AgentReportSchema || report.Status != probatio.StatusOK {
		t.Fatalf("unexpected verify report: %+v", report)
	}

	// 5. Negative CLI checks.
	// 5a. Self-assessment via CLI issue.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"issue",
		"--key", privPath,
		"--issuer", "agent-delta",
		"--suite", committedPath,
		"--answers", answersPath,
		"--submission", subPath,
		"--context", "local-review",
		"--ttl", "4h",
		"--now", now.Format(time.RFC3339),
	}, &stdout, &stderr); code != exitError {
		t.Fatalf("expected self-assessment issue exit %d, got %d", exitError, code)
	}

	// 5b. Context replay via CLI verify (--report emits status error).
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", pubPath,
		"--credential", credPath,
		"--subject", "agent-delta",
		"--suite-digest", commitOut.SuiteDigest,
		"--context", "wrong-context",
		"--now", now.Add(time.Hour).Format(time.RFC3339),
		"--report",
	}, &stdout, &stderr); code != exitError {
		t.Fatalf("expected context replay exit %d, got %d", exitError, code)
	}
	var errReport probatio.AgentReport
	if err := json.Unmarshal(stdout.Bytes(), &errReport); err != nil {
		t.Fatalf("decode error report: %v", err)
	}
	if errReport.Status != probatio.StatusError {
		t.Fatalf("expected error status on replay failure, got %q", errReport.Status)
	}

	// 5c. Wrong pinned key.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", otherPubPath,
		"--credential", credPath,
		"--subject", "agent-delta",
		"--suite-digest", commitOut.SuiteDigest,
		"--context", "local-review",
		"--now", now.Add(time.Hour).Format(time.RFC3339),
	}, &stdout, &stderr); code != exitError {
		t.Fatalf("expected wrong pinned key exit %d, got %d", exitError, code)
	}

	// 5d. Expired credential.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", pubPath,
		"--credential", credPath,
		"--subject", "agent-delta",
		"--suite-digest", commitOut.SuiteDigest,
		"--context", "local-review",
		"--now", now.Add(5 * time.Hour).Format(time.RFC3339),
	}, &stdout, &stderr); code != exitError {
		t.Fatalf("expected expired credential exit %d, got %d", exitError, code)
	}

	// 5e. Tampered credential file.
	tamperedPath := filepath.Join(tmp, "credential.tampered.json")
	rawCred, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("read credential: %v", err)
	}
	tamperedCred := strings.Replace(string(rawCred), `"model": "example-model-2"`, `"model": "forged-model"`, 1)
	if err := os.WriteFile(tamperedPath, []byte(tamperedCred), 0o644); err != nil {
		t.Fatalf("write tampered credential: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", pubPath,
		"--credential", tamperedPath,
		"--subject", "agent-delta",
		"--suite-digest", commitOut.SuiteDigest,
		"--context", "local-review",
		"--now", now.Add(time.Hour).Format(time.RFC3339),
	}, &stdout, &stderr); code != exitError {
		t.Fatalf("expected tampered credential exit %d, got %d", exitError, code)
	}

	// 5f. Duplicate case in submission via CLI issue.
	dupSubPath := filepath.Join(tmp, "submission.dup.json")
	dupSub := sub
	dupSub.Responses = append([]probatio.SubmissionResponse{}, sub.Responses...)
	dupSub.Responses = append(dupSub.Responses, probatio.SubmissionResponse{ID: "c1", Output: "yes"})
	writeJSONFile(t, dupSubPath, dupSub)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"issue",
		"--key", privPath,
		"--issuer", "assessor-lab-1",
		"--suite", committedPath,
		"--answers", answersPath,
		"--submission", dupSubPath,
		"--context", "local-review",
		"--ttl", "4h",
		"--now", now.Format(time.RFC3339),
	}, &stdout, &stderr); code != exitError {
		t.Fatalf("expected duplicate case exit %d, got %d", exitError, code)
	}

	// 5g. Unknown subcommand and missing flags return exitUsage.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"unknown-cmd"}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("expected unknown command exit %d, got %d", exitUsage, code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify", "--key", pubPath}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("expected missing verify flags exit %d, got %d", exitUsage, code)
	}

	// 6. Subject-key binding tests (unbound fails closed, matching passes, different fails, assessor fails).
	subjAPriv := filepath.Join(tmp, "subjectA.priv.pem")
	subjAPub := filepath.Join(tmp, "subjectA.pub.pem")
	subjBPriv := filepath.Join(tmp, "subjectB.priv.pem")
	subjBPub := filepath.Join(tmp, "subjectB.pub.pem")
	for _, pair := range [][2]string{{subjAPriv, subjAPub}, {subjBPriv, subjBPub}} {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"keygen", "--out-private", pair[0], "--out-public", pair[1]}, &stdout, &stderr); code != exitOK {
			t.Fatalf("keygen subject failed (%d): %s", code, stderr.String())
		}
	}

	// 6a. Unbound credential (issued without --subject-key) must fail verify --subject-key for both A and B.
	for _, sk := range []string{subjAPub, subjBPub} {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{
			"verify",
			"--key", pubPath,
			"--credential", credPath,
			"--subject", "agent-delta",
			"--suite", committedPath,
			"--context", "local-review",
			"--subject-key", sk,
			"--now", now.Add(time.Hour).Format(time.RFC3339),
		}, &stdout, &stderr); code != exitError {
			t.Fatalf("unbound credential + --subject-key %s exited %d, want %d", sk, code, exitError)
		}
	}

	// 6b. Bound credential (issued WITH --subject-key A) passes for A, fails for B, fails for assessor key.
	boundCredPath := filepath.Join(tmp, "credential.bound.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"issue",
		"--key", privPath,
		"--issuer", "assessor-lab-1",
		"--suite", committedPath,
		"--answers", answersPath,
		"--submission", subPath,
		"--subject-key", subjAPub,
		"--context", "local-review",
		"--ttl", "4h",
		"--now", now.Format(time.RFC3339),
		"--out", boundCredPath,
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("bound issue failed (%d): %s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", pubPath,
		"--credential", boundCredPath,
		"--subject", "agent-delta",
		"--suite", committedPath,
		"--context", "local-review",
		"--subject-key", subjAPub,
		"--now", now.Add(time.Hour).Format(time.RFC3339),
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("bound credential + matching --subject-key A failed (%d): %s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", pubPath,
		"--credential", boundCredPath,
		"--subject", "agent-delta",
		"--suite", committedPath,
		"--context", "local-review",
		"--subject-key", subjBPub,
		"--now", now.Add(time.Hour).Format(time.RFC3339),
	}, &stdout, &stderr); code != exitError {
		t.Fatalf("bound credential + different --subject-key B exited %d, want %d", code, exitError)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", pubPath,
		"--credential", boundCredPath,
		"--subject", "agent-delta",
		"--suite", committedPath,
		"--context", "local-review",
		"--subject-key", pubPath,
		"--now", now.Add(time.Hour).Format(time.RFC3339),
	}, &stdout, &stderr); code != exitError {
		t.Fatalf("bound credential + assessor --subject-key exited %d, want %d", code, exitError)
	}

	// 7. Keygen --force replaces pre-existing 0644 file atomically at 0600 and refuses symlinks.
	preExistingPriv := filepath.Join(tmp, "preexisting.priv.pem")
	preExistingPub := filepath.Join(tmp, "preexisting.pub.pem")
	if err := os.WriteFile(preExistingPriv, []byte("old-public-content"), 0o644); err != nil {
		t.Fatalf("seed preexisting file: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--force", "--out-private", preExistingPriv, "--out-public", preExistingPub}, &stdout, &stderr); code != exitOK {
		t.Fatalf("keygen --force over regular file failed (%d): %s", code, stderr.String())
	}
	fi, err := os.Stat(preExistingPriv)
	if err != nil {
		t.Fatalf("stat forced private key: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("forced private key mode = %o, want 0600", perm)
	}

	symlinkTarget := filepath.Join(tmp, "target.txt")
	if err := os.WriteFile(symlinkTarget, []byte("keep-me"), 0o644); err != nil {
		t.Fatalf("seed symlink target: %v", err)
	}
	symlinkPriv := filepath.Join(tmp, "symlink.priv.pem")
	symlinkPub := filepath.Join(tmp, "symlink.pub.pem")
	if err := os.Symlink(symlinkTarget, symlinkPriv); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"keygen", "--force", "--out-private", symlinkPriv, "--out-public", symlinkPub}, &stdout, &stderr); code != exitError {
		t.Fatalf("keygen --force over symlink exited %d, want %d", code, exitError)
	}
	preserved, err := os.ReadFile(symlinkTarget)
	if err != nil || string(preserved) != "keep-me" {
		t.Fatalf("symlink target was modified: %q, err=%v", string(preserved), err)
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestCLIMissingExpectedAndOutputRejectedAndEmptyStringPreserved(t *testing.T) {
	tmp := t.TempDir()
	privPath := filepath.Join(tmp, "assessor.priv.pem")
	pubPath := filepath.Join(tmp, "assessor.pub.pem")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"keygen", "--out-private", privPath, "--out-public", pubPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("keygen failed (%d): %s", code, stderr.String())
	}

	rawSuitePath := filepath.Join(tmp, "suite.raw.json")
	if err := os.WriteFile(rawSuitePath, []byte(`{
  "schema": "probatio.suite/v1",
  "suite_id": "tool-hygiene-blind",
  "version": "1.0.0",
  "cases": [
    {"id": "c1", "prompt": "Case 1"},
    {"id": "c2", "prompt": "Case 2"}
  ]
}`), 0o644); err != nil {
		t.Fatalf("write raw suite: %v", err)
	}

	// 1. Omitted expected fields in answer key must be rejected by commit.
	missingExpectedPath := filepath.Join(tmp, "answers.missing.json")
	if err := os.WriteFile(missingExpectedPath, []byte(`{
  "schema": "probatio.answer-key/v1",
  "suite_id": "tool-hygiene-blind",
  "version": "1.0.0",
  "nonce": "local-blinding-nonce-7a4e91c2b8f0",
  "answers": [
    {"id": "c1", "match_mode": "exact"},
    {"id": "c2", "match_mode": "case_insensitive"}
  ]
}`), 0o644); err != nil {
		t.Fatalf("write missing expected answers: %v", err)
	}
	committedPath := filepath.Join(tmp, "suite.committed.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"commit", "--suite", rawSuitePath, "--answers", missingExpectedPath, "--out", committedPath}, &stdout, &stderr); code != exitError {
		t.Fatalf("commit with omitted expected exited %d, want %d", code, exitError)
	}

	// 2. Null expected fields in answer key must be rejected by commit.
	nullExpectedPath := filepath.Join(tmp, "answers.null.json")
	if err := os.WriteFile(nullExpectedPath, []byte(`{
  "schema": "probatio.answer-key/v1",
  "suite_id": "tool-hygiene-blind",
  "version": "1.0.0",
  "nonce": "local-blinding-nonce-7a4e91c2b8f0",
  "answers": [
    {"id": "c1", "expected": null},
    {"id": "c2", "expected": "no"}
  ]
}`), 0o644); err != nil {
		t.Fatalf("write null expected answers: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"commit", "--suite", rawSuitePath, "--answers", nullExpectedPath, "--out", committedPath}, &stdout, &stderr); code != exitError {
		t.Fatalf("commit with null expected exited %d, want %d", code, exitError)
	}

	// 3. Explicit empty strings in answer key commit cleanly.
	emptyExpectedPath := filepath.Join(tmp, "answers.empty.json")
	if err := os.WriteFile(emptyExpectedPath, []byte(`{
  "schema": "probatio.answer-key/v1",
  "suite_id": "tool-hygiene-blind",
  "version": "1.0.0",
  "nonce": "local-blinding-nonce-7a4e91c2b8f0",
  "answers": [
    {"id": "c1", "expected": ""},
    {"id": "c2", "expected": ""}
  ]
}`), 0o644); err != nil {
		t.Fatalf("write empty expected answers: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"commit", "--suite", rawSuitePath, "--answers", emptyExpectedPath, "--out", committedPath}, &stdout, &stderr); code != exitOK {
		t.Fatalf("commit with explicit empty expected failed (%d): %s", code, stderr.String())
	}
	var commitOut struct {
		SuiteDigest string `json:"suite_digest"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &commitOut); err != nil {
		t.Fatalf("decode commit output: %v", err)
	}

	// 4. Omitted or null output fields in submission must be rejected by issue.
	for name, responsesJSON := range map[string]string{
		"missing_output": `[{"id":"c1"},{"id":"c2"}]`,
		"null_output":    `[{"id":"c1","output":null},{"id":"c2","output":""}]`,
	} {
		subPath := filepath.Join(tmp, "sub."+name+".json")
		if err := os.WriteFile(subPath, []byte(`{
  "schema": "probatio.submission/v1",
  "suite_id": "tool-hygiene-blind",
  "suite_version": "1.0.0",
  "suite_digest": "`+commitOut.SuiteDigest+`",
  "subject": "agent-worker-01",
  "model": "example-model-v1",
  "toolchain": "go1.26/local-sandbox",
  "submitted_at": "2026-12-13T21:30:00Z",
  "responses": `+responsesJSON+`
}`), 0o644); err != nil {
			t.Fatalf("write %s submission: %v", name, err)
		}
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{
			"issue",
			"--key", privPath,
			"--issuer", "independent-assessor-01",
			"--suite", committedPath,
			"--answers", emptyExpectedPath,
			"--submission", subPath,
			"--context", "staging-task-routing",
			"--ttl", "24h",
			"--now", "2026-12-13T21:35:00Z",
		}, &stdout, &stderr); code != exitError {
			t.Fatalf("issue with %s exited %d, want %d", name, code, exitError)
		}
	}

	// 5. Explicit empty output strings in submission grade 2/2, issue, and verify.
	explicitEmptySubPath := filepath.Join(tmp, "sub.empty.json")
	credPath := filepath.Join(tmp, "cred.empty.json")
	if err := os.WriteFile(explicitEmptySubPath, []byte(`{
  "schema": "probatio.submission/v1",
  "suite_id": "tool-hygiene-blind",
  "suite_version": "1.0.0",
  "suite_digest": "`+commitOut.SuiteDigest+`",
  "subject": "agent-worker-01",
  "model": "example-model-v1",
  "toolchain": "go1.26/local-sandbox",
  "submitted_at": "2026-12-13T21:30:00Z",
  "responses": [
    {"id": "c1", "output": ""},
    {"id": "c2", "output": ""}
  ]
}`), 0o644); err != nil {
		t.Fatalf("write explicit empty submission: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"issue",
		"--key", privPath,
		"--issuer", "independent-assessor-01",
		"--suite", committedPath,
		"--answers", emptyExpectedPath,
		"--submission", explicitEmptySubPath,
		"--context", "staging-task-routing",
		"--ttl", "24h",
		"--now", "2026-12-13T21:35:00Z",
		"--out", credPath,
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("issue with explicit empty strings failed (%d): %s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"--key", pubPath,
		"--credential", credPath,
		"--subject", "agent-worker-01",
		"--suite", committedPath,
		"--context", "staging-task-routing",
		"--min-score", "2",
		"--now", "2026-12-13T22:00:00Z",
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("verify explicit empty strings failed (%d): %s", code, stderr.String())
	}
}
