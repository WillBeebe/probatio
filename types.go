// Package probatio implements portable, time-limited agent qualification
// credentials backed by blind challenge suites and independent Ed25519
// assessment.
//
// Probatio is an experimental library intended solely for low-stakes evaluation
// and capability signaling. It must not be used for high-stakes, safety-critical,
// legal, medical, financial, or autonomous authorization decisions.
package probatio

import (
	"errors"
	"strings"
	"time"
)

const (
	// SuiteSchema identifies versioned blind challenge suites.
	SuiteSchema = "probatio.suite/v1"
	// AnswerKeySchema identifies held-back expected answer keys.
	AnswerKeySchema = "probatio.answer-key/v1"
	// SubmissionSchema identifies agent submissions against a blind suite.
	SubmissionSchema = "probatio.submission/v1"
	// CredentialSchema identifies signed qualification credentials.
	CredentialSchema = "probatio.credential/v1"
	// AgentReportSchema identifies the Legatus-compatible agent report envelope.
	AgentReportSchema = "agent-report/v1"

	// AlgorithmEd25519 is the only supported signature algorithm.
	AlgorithmEd25519 = "Ed25519"

	// DefaultMaxValidity caps credential lifetime when callers do not override it.
	DefaultMaxValidity = 30 * 24 * time.Hour

	// DefaultUseNotice is embedded in every issued credential to make experimental
	// boundaries explicit and tamper-evident.
	DefaultUseNotice = "Experimental qualification credential only; prohibited for high-stakes, safety-critical, medical, legal, financial, or autonomous authorization decisions."

	// MatchModeExact requires byte-for-byte equality between submission output and expected answer.
	MatchModeExact = "exact"
	// MatchModeTrimmed trims leading and trailing Unicode whitespace before comparing.
	MatchModeTrimmed = "trimmed"
	// MatchModeCaseInsensitive trims whitespace and folds ASCII/Unicode case before comparing.
	MatchModeCaseInsensitive = "case_insensitive"

	domainAnswerKey  = "probatio.answer-key.v1\n"
	domainSuite      = "probatio.suite.v1\n"
	domainSubmission = "probatio.submission.v1\n"
	domainCredential = "probatio.credential.v1\n"
)

// Sentinel errors returned by suite commitment, grading, issuance, and verification.
var (
	ErrInvalidInput          = errors.New("probatio: invalid input")
	ErrDuplicateCase         = errors.New("probatio: duplicate test case ID")
	ErrUnknownCase           = errors.New("probatio: unknown test case ID")
	ErrSuiteAnswerMismatch   = errors.New("probatio: suite and answer key do not match")
	ErrCommitmentMismatch    = errors.New("probatio: answer key commitment mismatch")
	ErrSelfAssessment        = errors.New("probatio: self-assessment is prohibited")
	ErrInvalidTimeRange      = errors.New("probatio: invalid credential time range")
	ErrCredentialNotYetValid = errors.New("probatio: credential is not yet valid")
	ErrCredentialExpired     = errors.New("probatio: credential has expired")
	ErrInvalidSignature      = errors.New("probatio: invalid Ed25519 signature")
	ErrKeyMismatch           = errors.New("probatio: issuer key ID does not match pinned public key")
	ErrSubjectMismatch       = errors.New("probatio: credential subject mismatch")
	ErrSuiteMismatch         = errors.New("probatio: credential suite mismatch")
	ErrContextMismatch       = errors.New("probatio: credential context mismatch")
	ErrIssuerMismatch        = errors.New("probatio: credential issuer mismatch")
	ErrModelMismatch         = errors.New("probatio: credential model mismatch")
	ErrToolchainMismatch     = errors.New("probatio: credential toolchain mismatch")
	ErrInvalidScore          = errors.New("probatio: invalid score or denominator")
	ErrScoreBelowThreshold   = errors.New("probatio: credential score below required threshold")
	ErrHighStakesProhibited  = errors.New("probatio: credential missing required non-high-stakes constraint")
	ErrUnsupportedAlgorithm  = errors.New("probatio: unsupported signature algorithm")
)

// ChallengeCase is a single prompt in a versioned blind challenge suite.
type ChallengeCase struct {
	ID     string `json:"id"`
	Prompt string `json:"prompt"`
}

// Suite is a versioned blind test suite distributed to the agent under test.
// Expected answers are held back and bound only through AnswerKeyCommitment.
type Suite struct {
	Schema              string          `json:"schema"`
	SuiteID             string          `json:"suite_id"`
	Version             string          `json:"version"`
	Description         string          `json:"description,omitempty"`
	Cases               []ChallengeCase `json:"cases"`
	AnswerKeyCommitment string          `json:"answer_key_commitment"`
}

// ExpectedAnswer holds the assessor's private expected output for one test case ID.
type ExpectedAnswer struct {
	ID        string `json:"id"`
	Expected  string `json:"expected"`
	MatchMode string `json:"match_mode,omitempty"`
}

// AnswerKey contains the held-back expected answers for a versioned Suite.
// Nonce blinds low-entropy answers inside AnswerKeyCommitment.
type AnswerKey struct {
	Schema  string           `json:"schema"`
	SuiteID string           `json:"suite_id"`
	Version string           `json:"version"`
	Nonce   string           `json:"nonce"`
	Answers []ExpectedAnswer `json:"answers"`
}

// SubmissionResponse is an agent's answer for a single test case ID.
type SubmissionResponse struct {
	ID     string `json:"id"`
	Output string `json:"output"`
}

// Submission captures an agent's outputs for a committed blind Suite.
type Submission struct {
	Schema       string               `json:"schema"`
	SuiteID      string               `json:"suite_id"`
	SuiteVersion string               `json:"suite_version"`
	SuiteDigest  string               `json:"suite_digest"`
	Subject      string               `json:"subject"`
	SubjectKeyID string               `json:"subject_key_id,omitempty"`
	Model        string               `json:"model"`
	Toolchain    string               `json:"toolchain"`
	SubmittedAt  time.Time            `json:"submitted_at"`
	Responses    []SubmissionResponse `json:"responses"`
}

// CaseResult records the pass/fail outcome for a single test case without
// revealing the held-back expected answer.
type CaseResult struct {
	ID      string `json:"id"`
	Passed  bool   `json:"passed"`
	Missing bool   `json:"missing,omitempty"`
}

// GradeResult summarizes blind comparison of a Submission against an AnswerKey.
type GradeResult struct {
	SuiteID             string       `json:"suite_id"`
	SuiteVersion        string       `json:"suite_version"`
	SuiteDigest         string       `json:"suite_digest"`
	AnswerKeyCommitment string       `json:"answer_key_commitment"`
	SubmissionDigest    string       `json:"submission_digest"`
	Score               int          `json:"score"`
	Denominator         int          `json:"denominator"`
	CaseResults         []CaseResult `json:"case_results"`
}

// CredentialClaims are the canonical fields signed by an independent assessor.
type CredentialClaims struct {
	Schema               string    `json:"schema"`
	CredentialID         string    `json:"credential_id"`
	Issuer               string    `json:"issuer"`
	IssuerKeyID          string    `json:"issuer_key_id"`
	Subject              string    `json:"subject"`
	SubjectKeyID         string    `json:"subject_key_id,omitempty"`
	Model                string    `json:"model"`
	Toolchain            string    `json:"toolchain"`
	Context              string    `json:"context"`
	SuiteID              string    `json:"suite_id"`
	SuiteVersion         string    `json:"suite_version"`
	SuiteDigest          string    `json:"suite_digest"`
	AnswerKeyCommitment  string    `json:"answer_key_commitment"`
	SubmissionDigest     string    `json:"submission_digest"`
	Score                int       `json:"score"`
	Denominator          int       `json:"denominator"`
	IssuedAt             time.Time `json:"issued_at"`
	NotBefore            time.Time `json:"not_before"`
	ExpiresAt            time.Time `json:"expires_at"`
	HighStakesProhibited bool      `json:"high_stakes_prohibited"`
	UseNotice            string    `json:"use_notice"`
}

// Credential is a portable, signed, time-limited qualification attestation.
type Credential struct {
	Claims    CredentialClaims `json:"claims"`
	Algorithm string           `json:"algorithm"`
	Signature string           `json:"signature"`
}

func isValidToken(s string) bool {
	return s != "" && strings.TrimSpace(s) == s
}

func isNonEmptyText(s string) bool {
	return strings.TrimSpace(s) != ""
}

func normalizeIdentity(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func isValidSHA256Digest(s string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	hexPart := s[len(prefix):]
	if len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}
