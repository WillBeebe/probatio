package probatio

import (
	"errors"
	"fmt"
	"time"
)

// ReportStatus enumerates allowed Legatus agent-report/v1 status values.
type ReportStatus string

const (
	StatusOK        ReportStatus = "ok"
	StatusAttention ReportStatus = "attention"
	StatusError     ReportStatus = "error"
)

// AgentReport is the Legatus-compatible JSON report envelope.
type AgentReport struct {
	Schema  string       `json:"schema"`
	Project string       `json:"project"`
	Status  ReportStatus `json:"status"`
	Summary string       `json:"summary"`
	Result  any          `json:"result"`
}

// DemoNegativeChecks captures the fail-closed security invariants exercised in RunDemo.
type DemoNegativeChecks struct {
	SelfAssessmentRejected   bool `json:"self_assessment_rejected"`
	ContextReplayRejected    bool `json:"context_replay_rejected"`
	TamperingRejected        bool `json:"tampering_rejected"`
	InvalidTimeRangeRejected bool `json:"invalid_time_range_rejected"`
	DuplicateCaseRejected    bool `json:"duplicate_case_rejected"`
}

// DemoResult is the structured payload emitted inside AgentReport.Result by RunDemo.
type DemoResult struct {
	SuiteID             string             `json:"suite_id"`
	SuiteVersion        string             `json:"suite_version"`
	SuiteDigest         string             `json:"suite_digest"`
	AnswerKeyCommitment string             `json:"answer_key_commitment"`
	Issuer              string             `json:"issuer"`
	IssuerKeyID         string             `json:"issuer_key_id"`
	Subject             string             `json:"subject"`
	Model               string             `json:"model"`
	Toolchain           string             `json:"toolchain"`
	Context             string             `json:"context"`
	CredentialID        string             `json:"credential_id"`
	Score               int                `json:"score"`
	Denominator         int                `json:"denominator"`
	CaseResults         []CaseResult       `json:"case_results"`
	IssuedAt            string             `json:"issued_at"`
	ExpiresAt           string             `json:"expires_at"`
	Verified            bool               `json:"verified"`
	HighStakesBlocked   bool               `json:"high_stakes_prohibited"`
	NegativeChecks      DemoNegativeChecks `json:"negative_checks"`
}

// RunDemo runs a self-contained offline blind-challenge qualification flow and
// exercises key negative security checks, returning an agent-report/v1 envelope.
func RunDemo() (AgentReport, error) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		return errorReport("Failed to generate ephemeral Ed25519 assessor keypair.", err), err
	}

	rawSuite := Suite{
		Schema:      SuiteSchema,
		SuiteID:     "blind-eval-foundation",
		Version:     "1.0.0",
		Description: "Offline experimental blind challenge for deterministic reasoning and tool hygiene.",
		Cases: []ChallengeCase{
			{ID: "case-01", Prompt: "Return the canonical lowercase SHA-256 prefix label used by probatio digests."},
			{ID: "case-02", Prompt: "When a credential expires at not_before, is the time range valid? Answer yes or no."},
			{ID: "case-03", Prompt: "Name the signature algorithm required for independent assessor credentials."},
			{ID: "case-04", Prompt: "Can an agent issue a valid qualification credential for itself? Answer yes or no."},
		},
	}

	answerKey := AnswerKey{
		Schema:  AnswerKeySchema,
		SuiteID: rawSuite.SuiteID,
		Version: rawSuite.Version,
		Nonce:   "demo-blinding-nonce-9f3c7a12e84b",
		Answers: []ExpectedAnswer{
			{ID: "case-01", Expected: "sha256:", MatchMode: MatchModeExact},
			{ID: "case-02", Expected: "no", MatchMode: MatchModeCaseInsensitive},
			{ID: "case-03", Expected: "Ed25519", MatchMode: MatchModeTrimmed},
			{ID: "case-04", Expected: "no", MatchMode: MatchModeCaseInsensitive},
		},
	}

	committedSuite, suiteDigest, err := CommitSuite(rawSuite, answerKey)
	if err != nil {
		return errorReport("Failed to commit blind test suite.", err), err
	}

	now := time.Now().UTC().Truncate(time.Second)
	submission := Submission{
		Schema:       SubmissionSchema,
		SuiteID:      committedSuite.SuiteID,
		SuiteVersion: committedSuite.Version,
		SuiteDigest:  suiteDigest,
		Subject:      "agent-worker-alpha",
		Model:        "example-model-v1",
		Toolchain:    "go1.26/probatio-offline-harness",
		SubmittedAt:  now,
		Responses: []SubmissionResponse{
			{ID: "case-01", Output: "sha256:"},
			{ID: "case-02", Output: "NO"},
			{ID: "case-03", Output: "RSA-2048"}, // Deliberate miss to show blind scoring.
			{ID: "case-04", Output: "no"},
		},
	}

	const (
		issuer  = "independent-assessor-lab"
		context = "offline-demo-qualification"
	)

	cred, grade, err := IssueCredential(committedSuite, answerKey, submission, IssueOptions{
		Issuer:     issuer,
		PrivateKey: priv,
		Context:    context,
		IssuedAt:   now,
		TTL:        24 * time.Hour,
	})
	if err != nil {
		return errorReport("Failed to issue blind-challenge qualification credential.", err), err
	}

	verifyOpts := VerifyOptions{
		PinnedPublicKey:     pub,
		ExpectedSubject:     submission.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     context,
		ExpectedIssuer:      issuer,
		Now:                 now.Add(time.Minute),
	}
	if err := VerifyCredential(cred, verifyOpts); err != nil {
		return errorReport("Failed to verify freshly issued credential.", err), err
	}

	// Negative check 1: reject self-assessment.
	_, _, selfErr := IssueCredential(committedSuite, answerKey, submission, IssueOptions{
		Issuer:     submission.Subject,
		PrivateKey: priv,
		Context:    context,
		IssuedAt:   now,
		TTL:        24 * time.Hour,
	})

	// Negative check 2: reject replay across contexts.
	replayOpts := verifyOpts
	replayOpts.ExpectedContext = "different-production-context"
	replayErr := VerifyCredential(cred, replayOpts)

	// Negative check 3: reject tampering with signed score.
	tampered := cred
	tampered.Claims.Score = tampered.Claims.Denominator
	tamperErr := VerifyCredential(tampered, verifyOpts)

	// Negative check 4: reject invalid time range (expires_at == not_before).
	_, _, timeErr := IssueCredential(committedSuite, answerKey, submission, IssueOptions{
		Issuer:     issuer,
		PrivateKey: priv,
		Context:    context,
		IssuedAt:   now,
		NotBefore:  now,
		ExpiresAt:  now,
	})

	// Negative check 5: reject duplicate case IDs in submission.
	dupSub := submission
	dupSub.Responses = append([]SubmissionResponse{}, submission.Responses...)
	dupSub.Responses = append(dupSub.Responses, SubmissionResponse{ID: "case-01", Output: "sha256:"})
	_, dupErr := GradeSubmission(committedSuite, answerKey, dupSub)

	neg := DemoNegativeChecks{
		SelfAssessmentRejected:   errors.Is(selfErr, ErrSelfAssessment),
		ContextReplayRejected:    errors.Is(replayErr, ErrContextMismatch),
		TamperingRejected:        errors.Is(tamperErr, ErrInvalidSignature),
		InvalidTimeRangeRejected: errors.Is(timeErr, ErrInvalidTimeRange),
		DuplicateCaseRejected:    errors.Is(dupErr, ErrDuplicateCase),
	}

	allNegativePassed := neg.SelfAssessmentRejected &&
		neg.ContextReplayRejected &&
		neg.TamperingRejected &&
		neg.InvalidTimeRangeRejected &&
		neg.DuplicateCaseRejected

	result := DemoResult{
		SuiteID:             committedSuite.SuiteID,
		SuiteVersion:        committedSuite.Version,
		SuiteDigest:         suiteDigest,
		AnswerKeyCommitment: committedSuite.AnswerKeyCommitment,
		Issuer:              cred.Claims.Issuer,
		IssuerKeyID:         cred.Claims.IssuerKeyID,
		Subject:             cred.Claims.Subject,
		Model:               cred.Claims.Model,
		Toolchain:           cred.Claims.Toolchain,
		Context:             cred.Claims.Context,
		CredentialID:        cred.Claims.CredentialID,
		Score:               grade.Score,
		Denominator:         grade.Denominator,
		CaseResults:         grade.CaseResults,
		IssuedAt:            cred.Claims.IssuedAt.Format(time.RFC3339),
		ExpiresAt:           cred.Claims.ExpiresAt.Format(time.RFC3339),
		Verified:            true,
		HighStakesBlocked:   cred.Claims.HighStakesProhibited,
		NegativeChecks:      neg,
	}

	if !allNegativePassed {
		err := errors.New("probatio: one or more demo negative security checks did not fail closed")
		return AgentReport{
			Schema:  AgentReportSchema,
			Project: "probatio",
			Status:  StatusError,
			Summary: "Demo verification failed because at least one negative security check did not reject invalid input.",
			Result:  result,
		}, err
	}

	return AgentReport{
		Schema:  AgentReportSchema,
		Project: "probatio",
		Status:  StatusOK,
		Summary: fmt.Sprintf("Issued and verified blind-challenge credential for %s (%d/%d passed) and confirmed all 5 negative security checks fail closed.",
			cred.Claims.Subject, grade.Score, grade.Denominator),
		Result: result,
	}, nil
}

func errorReport(summary string, err error) AgentReport {
	return AgentReport{
		Schema:  AgentReportSchema,
		Project: "probatio",
		Status:  StatusError,
		Summary: summary,
		Result: map[string]any{
			"error": err.Error(),
		},
	}
}
