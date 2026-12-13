package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/probatio"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "commit":
		return runCommit(args[1:], stdout, stderr)
	case "issue":
		return runIssue(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "probatio: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `probatio - experimental blind-challenge agent qualification CLI (no high-stakes use)

Usage:
  probatio <command> [flags]

Commands:
  demo      Run an offline blind-challenge demo and emit one agent-report/v1 JSON object
  keygen    Generate a local Ed25519 assessor keypair (PKCS#8 private, PKIX public PEM)
  commit    Validate a suite and held-back answer key, writing a committed blind suite
  issue     Grade a blind submission and sign a time-limited credential with a local key
  verify    Verify a credential with an independently pinned key, subject, suite, and context
  help      Show this help message
`)
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "probatio demo: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}

	report, err := probatio.RunDemo()
	if writeErr := writeJSONLine(stdout, report); writeErr != nil {
		fmt.Fprintf(stderr, "probatio demo: encode report: %v\n", writeErr)
		return exitError
	}
	if err != nil {
		return exitError
	}
	return exitOK
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPriv := fs.String("out-private", "", "Output path for Ed25519 PKCS#8 private key PEM (required)")
	outPub := fs.String("out-public", "", "Output path for Ed25519 PKIX public key PEM (required)")
	force := fs.Bool("force", false, "Overwrite existing key files")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(*outPriv) == "" || strings.TrimSpace(*outPub) == "" {
		fmt.Fprintln(stderr, "probatio keygen: --out-private and --out-public are required")
		return exitUsage
	}
	if pathsAlias(*outPriv, *outPub) {
		fmt.Fprintln(stderr, "probatio keygen: --out-private and --out-public must be distinct paths")
		return exitUsage
	}

	pub, priv, err := probatio.GenerateKeypair()
	if err != nil {
		fmt.Fprintf(stderr, "probatio keygen: %v\n", err)
		return exitError
	}
	keyID, err := probatio.KeyID(pub)
	if err != nil {
		fmt.Fprintf(stderr, "probatio keygen: %v\n", err)
		return exitError
	}
	privPEM, err := probatio.EncodePrivateKeyPEM(priv)
	if err != nil {
		fmt.Fprintf(stderr, "probatio keygen: %v\n", err)
		return exitError
	}
	pubPEM, err := probatio.EncodePublicKeyPEM(pub)
	if err != nil {
		fmt.Fprintf(stderr, "probatio keygen: %v\n", err)
		return exitError
	}

	if err := writeFileSafe(*outPriv, privPEM, 0o600, *force); err != nil {
		fmt.Fprintf(stderr, "probatio keygen: write private key: %v\n", err)
		return exitError
	}
	if err := writeFileSafe(*outPub, pubPEM, 0o644, *force); err != nil {
		fmt.Fprintf(stderr, "probatio keygen: write public key: %v\n", err)
		return exitError
	}

	out := map[string]any{
		"key_id":           keyID,
		"private_key_path": *outPriv,
		"public_key_path":  *outPub,
	}
	if err := writeJSONLine(stdout, out); err != nil {
		fmt.Fprintf(stderr, "probatio keygen: encode output: %v\n", err)
		return exitError
	}
	return exitOK
}

func runCommit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("commit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	suitePath := fs.String("suite", "", "Path to input suite JSON (required)")
	answersPath := fs.String("answers", "", "Path to held-back answer key JSON (required)")
	outPath := fs.String("out", "", "Output path for committed blind suite JSON (required)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *suitePath == "" || *answersPath == "" || *outPath == "" {
		fmt.Fprintln(stderr, "probatio commit: --suite, --answers, and --out are required")
		return exitUsage
	}

	var rawSuite probatio.Suite
	if err := readStrictJSONFile(*suitePath, &rawSuite); err != nil {
		fmt.Fprintf(stderr, "probatio commit: suite: %v\n", err)
		return exitError
	}
	var answerKey probatio.AnswerKey
	if err := readStrictJSONFile(*answersPath, &answerKey); err != nil {
		fmt.Fprintf(stderr, "probatio commit: answers: %v\n", err)
		return exitError
	}

	committed, digest, err := probatio.CommitSuite(rawSuite, answerKey)
	if err != nil {
		fmt.Fprintf(stderr, "probatio commit: %v\n", err)
		return exitError
	}

	if err := writePrettyJSONFile(*outPath, committed, 0o644); err != nil {
		fmt.Fprintf(stderr, "probatio commit: write committed suite: %v\n", err)
		return exitError
	}

	summary := map[string]any{
		"suite_id":              committed.SuiteID,
		"version":               committed.Version,
		"case_count":            len(committed.Cases),
		"answer_key_commitment": committed.AnswerKeyCommitment,
		"suite_digest":          digest,
		"out":                   *outPath,
	}
	if err := writeJSONLine(stdout, summary); err != nil {
		fmt.Fprintf(stderr, "probatio commit: encode output: %v\n", err)
		return exitError
	}
	return exitOK
}

func runIssue(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "Path to explicit local Ed25519 private key PEM (required)")
	issuer := fs.String("issuer", "", "Independent assessor identity (required)")
	suitePath := fs.String("suite", "", "Path to committed blind suite JSON (required)")
	answersPath := fs.String("answers", "", "Path to held-back answer key JSON (required)")
	submissionPath := fs.String("submission", "", "Path to agent submission JSON (required)")
	context := fs.String("context", "", "Usage context bound into the credential (required)")
	ttlStr := fs.String("ttl", "", "Credential validity duration, e.g. 24h (required unless --expires-at is set)")
	nowStr := fs.String("now", "", "Optional RFC3339 issuance timestamp (defaults to UTC now)")
	notBeforeStr := fs.String("not-before", "", "Optional RFC3339 not_before timestamp")
	expiresAtStr := fs.String("expires-at", "", "Optional RFC3339 expires_at timestamp")
	subjectKeyPath := fs.String("subject-key", "", "Optional subject Ed25519 public key PEM for key-level self-assessment check")
	outPath := fs.String("out", "", "Optional output path for signed credential JSON (prints credential to stdout if omitted)")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *keyPath == "" || *issuer == "" || *suitePath == "" || *answersPath == "" || *submissionPath == "" || *context == "" {
		fmt.Fprintln(stderr, "probatio issue: --key, --issuer, --suite, --answers, --submission, and --context are required")
		return exitUsage
	}

	var ttl time.Duration
	if *ttlStr != "" {
		var err error
		ttl, err = time.ParseDuration(*ttlStr)
		if err != nil {
			fmt.Fprintf(stderr, "probatio issue: invalid --ttl: %v\n", err)
			return exitUsage
		}
	}
	issuedAt, err := parseOptionalTime(*nowStr)
	if err != nil {
		fmt.Fprintf(stderr, "probatio issue: invalid --now: %v\n", err)
		return exitUsage
	}
	notBefore, err := parseOptionalTime(*notBeforeStr)
	if err != nil {
		fmt.Fprintf(stderr, "probatio issue: invalid --not-before: %v\n", err)
		return exitUsage
	}
	expiresAt, err := parseOptionalTime(*expiresAtStr)
	if err != nil {
		fmt.Fprintf(stderr, "probatio issue: invalid --expires-at: %v\n", err)
		return exitUsage
	}
	if ttl == 0 && expiresAt.IsZero() {
		fmt.Fprintln(stderr, "probatio issue: either --ttl or --expires-at is required")
		return exitUsage
	}

	priv, err := probatio.LoadPrivateKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "probatio issue: %v\n", err)
		return exitError
	}

	var subjectPub ed25519.PublicKey
	if *subjectKeyPath != "" {
		subjectPub, err = probatio.LoadPublicKeyFile(*subjectKeyPath)
		if err != nil {
			fmt.Fprintf(stderr, "probatio issue: subject key: %v\n", err)
			return exitError
		}
	}

	var suite probatio.Suite
	if err := readStrictJSONFile(*suitePath, &suite); err != nil {
		fmt.Fprintf(stderr, "probatio issue: suite: %v\n", err)
		return exitError
	}
	var answerKey probatio.AnswerKey
	if err := readStrictJSONFile(*answersPath, &answerKey); err != nil {
		fmt.Fprintf(stderr, "probatio issue: answers: %v\n", err)
		return exitError
	}
	var submission probatio.Submission
	if err := readStrictJSONFile(*submissionPath, &submission); err != nil {
		fmt.Fprintf(stderr, "probatio issue: submission: %v\n", err)
		return exitError
	}

	cred, grade, err := probatio.IssueCredential(suite, answerKey, submission, probatio.IssueOptions{
		Issuer:           *issuer,
		PrivateKey:       priv,
		Context:          *context,
		SubjectPublicKey: subjectPub,
		IssuedAt:         issuedAt,
		NotBefore:        notBefore,
		ExpiresAt:        expiresAt,
		TTL:              ttl,
	})
	if err != nil {
		fmt.Fprintf(stderr, "probatio issue: %v\n", err)
		return exitError
	}

	if *outPath == "" {
		if err := writeJSONLine(stdout, cred); err != nil {
			fmt.Fprintf(stderr, "probatio issue: encode credential: %v\n", err)
			return exitError
		}
		return exitOK
	}

	if err := writePrettyJSONFile(*outPath, cred, 0o644); err != nil {
		fmt.Fprintf(stderr, "probatio issue: write credential: %v\n", err)
		return exitError
	}

	summary := map[string]any{
		"credential_id": cred.Claims.CredentialID,
		"issuer":        cred.Claims.Issuer,
		"issuer_key_id": cred.Claims.IssuerKeyID,
		"subject":       cred.Claims.Subject,
		"model":         cred.Claims.Model,
		"toolchain":     cred.Claims.Toolchain,
		"context":       cred.Claims.Context,
		"suite_digest":  cred.Claims.SuiteDigest,
		"score":         grade.Score,
		"denominator":   grade.Denominator,
		"case_results":  grade.CaseResults,
		"expires_at":    cred.Claims.ExpiresAt.Format(time.RFC3339),
		"out":           *outPath,
	}
	if err := writeJSONLine(stdout, summary); err != nil {
		fmt.Fprintf(stderr, "probatio issue: encode summary: %v\n", err)
		return exitError
	}
	return exitOK
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "Path to independently pinned Ed25519 public key PEM (required)")
	credPath := fs.String("credential", "", "Path to signed credential JSON (required)")
	expectedSubject := fs.String("subject", "", "Expected subject identity (required)")
	expectedContext := fs.String("context", "", "Expected usage context (required)")
	expectedSuiteDigest := fs.String("suite-digest", "", "Expected committed suite sha256 digest (required unless --suite is set)")
	suitePath := fs.String("suite", "", "Optional committed blind suite JSON to derive expected suite digest, ID, and version")
	expectedIssuer := fs.String("issuer", "", "Optional expected assessor identity")
	expectedModel := fs.String("model", "", "Optional expected model identifier")
	expectedToolchain := fs.String("toolchain", "", "Optional expected toolchain identifier")
	subjectKeyPath := fs.String("subject-key", "", "Optional subject public key PEM for independent key separation check")
	minScore := fs.Int("min-score", 0, "Optional minimum score required")
	nowStr := fs.String("now", "", "Optional RFC3339 verification clock (defaults to UTC now)")
	reportMode := fs.Bool("report", false, "Emit agent-report/v1 JSON envelope")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *keyPath == "" || *credPath == "" || *expectedSubject == "" || *expectedContext == "" || (*expectedSuiteDigest == "" && *suitePath == "") {
		fmt.Fprintln(stderr, "probatio verify: --key, --credential, --subject, --context, and (--suite-digest or --suite) are required")
		return exitUsage
	}

	now, err := parseOptionalTime(*nowStr)
	if err != nil {
		fmt.Fprintf(stderr, "probatio verify: invalid --now: %v\n", err)
		return exitUsage
	}

	pinnedPub, err := probatio.LoadPublicKeyFile(*keyPath)
	if err != nil {
		return emitVerifyFailure(stdout, stderr, *reportMode, err)
	}

	var cred probatio.Credential
	if err := readStrictJSONFile(*credPath, &cred); err != nil {
		return emitVerifyFailure(stdout, stderr, *reportMode, fmt.Errorf("credential: %w", err))
	}

	suiteDigest := *expectedSuiteDigest
	var expectedSuiteID, expectedSuiteVersion string
	if *suitePath != "" {
		var suite probatio.Suite
		if err := readStrictJSONFile(*suitePath, &suite); err != nil {
			return emitVerifyFailure(stdout, stderr, *reportMode, fmt.Errorf("suite: %w", err))
		}
		computed, err := suite.Digest()
		if err != nil {
			return emitVerifyFailure(stdout, stderr, *reportMode, fmt.Errorf("suite: %w", err))
		}
		if suiteDigest != "" && suiteDigest != computed {
			return emitVerifyFailure(stdout, stderr, *reportMode, fmt.Errorf("%w: --suite-digest %s disagrees with --suite digest %s", probatio.ErrSuiteMismatch, suiteDigest, computed))
		}
		suiteDigest = computed
		expectedSuiteID = suite.SuiteID
		expectedSuiteVersion = suite.Version
	}

	var subjectKeyID string
	if *subjectKeyPath != "" {
		subjectPub, err := probatio.LoadPublicKeyFile(*subjectKeyPath)
		if err != nil {
			return emitVerifyFailure(stdout, stderr, *reportMode, fmt.Errorf("subject key: %w", err))
		}
		subjectKeyID, err = probatio.KeyID(subjectPub)
		if err != nil {
			return emitVerifyFailure(stdout, stderr, *reportMode, err)
		}
	}

	err = probatio.VerifyCredential(cred, probatio.VerifyOptions{
		PinnedPublicKey:      pinnedPub,
		ExpectedSubject:      *expectedSubject,
		ExpectedSuiteDigest:  suiteDigest,
		ExpectedContext:      *expectedContext,
		ExpectedIssuer:       *expectedIssuer,
		ExpectedSuiteID:      expectedSuiteID,
		ExpectedSuiteVersion: expectedSuiteVersion,
		ExpectedModel:        *expectedModel,
		ExpectedToolchain:    *expectedToolchain,
		SubjectKeyID:         subjectKeyID,
		MinScore:             *minScore,
		Now:                  now,
	})
	if err != nil {
		return emitVerifyFailure(stdout, stderr, *reportMode, err)
	}

	payload := map[string]any{
		"verified":               true,
		"credential_id":          cred.Claims.CredentialID,
		"issuer":                 cred.Claims.Issuer,
		"issuer_key_id":          cred.Claims.IssuerKeyID,
		"subject":                cred.Claims.Subject,
		"model":                  cred.Claims.Model,
		"toolchain":              cred.Claims.Toolchain,
		"context":                cred.Claims.Context,
		"suite_id":               cred.Claims.SuiteID,
		"suite_version":          cred.Claims.SuiteVersion,
		"suite_digest":           cred.Claims.SuiteDigest,
		"score":                  cred.Claims.Score,
		"denominator":            cred.Claims.Denominator,
		"expires_at":             cred.Claims.ExpiresAt.Format(time.RFC3339),
		"high_stakes_prohibited": cred.Claims.HighStakesProhibited,
	}

	if *reportMode {
		report := probatio.AgentReport{
			Schema:  probatio.AgentReportSchema,
			Project: "probatio",
			Status:  probatio.StatusOK,
			Summary: fmt.Sprintf("Verified credential %s for %s (%d/%d) under context %q.",
				cred.Claims.CredentialID, cred.Claims.Subject, cred.Claims.Score, cred.Claims.Denominator, cred.Claims.Context),
			Result: payload,
		}
		if err := writeJSONLine(stdout, report); err != nil {
			fmt.Fprintf(stderr, "probatio verify: encode report: %v\n", err)
			return exitError
		}
		return exitOK
	}

	if err := writeJSONLine(stdout, payload); err != nil {
		fmt.Fprintf(stderr, "probatio verify: encode output: %v\n", err)
		return exitError
	}
	return exitOK
}

func emitVerifyFailure(stdout, stderr io.Writer, reportMode bool, err error) int {
	if reportMode {
		report := probatio.AgentReport{
			Schema:  probatio.AgentReportSchema,
			Project: "probatio",
			Status:  probatio.StatusError,
			Summary: "Credential verification failed.",
			Result: map[string]any{
				"verified": false,
				"error":    err.Error(),
			},
		}
		if writeErr := writeJSONLine(stdout, report); writeErr != nil {
			fmt.Fprintf(stderr, "probatio verify: encode report: %v\n", writeErr)
		}
		return exitError
	}
	fmt.Fprintf(stderr, "probatio verify: %v\n", err)
	return exitError
}

func readStrictJSONFile(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return probatio.UnmarshalStrict(data, dst)
}

func writePrettyJSONFile(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, perm)
}

func pathsAlias(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil && absA == absB {
		return true
	}
	infoA, errA := os.Lstat(a)
	infoB, errB := os.Lstat(b)
	if errA == nil && errB == nil && os.SameFile(infoA, infoB) {
		return true
	}
	return false
}

func writeFileSafe(path string, data []byte, perm os.FileMode, force bool) error {
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		if err := f.Chmod(perm); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		return f.Close()
	}

	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %q", path)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".probatio-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if perm != 0o600 {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", data)
	return err
}

func parseOptionalTime(raw string) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
