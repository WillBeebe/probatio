package probatio

import (
	"fmt"
	"slices"
	"strings"
)

// ValidateAnswerKey validates the structure and uniqueness of a held-back AnswerKey.
func (k AnswerKey) Validate() error {
	if k.Schema != AnswerKeySchema {
		return fmt.Errorf("%w: answer key schema must be %q", ErrInvalidInput, AnswerKeySchema)
	}
	if !isValidToken(k.SuiteID) {
		return fmt.Errorf("%w: answer key suite_id is required without outer whitespace", ErrInvalidInput)
	}
	if !isValidToken(k.Version) {
		return fmt.Errorf("%w: answer key version is required without outer whitespace", ErrInvalidInput)
	}
	if !isValidToken(k.Nonce) || len(k.Nonce) < 16 {
		return fmt.Errorf("%w: answer key nonce must be at least 16 non-whitespace characters", ErrInvalidInput)
	}
	if len(k.Answers) == 0 {
		return fmt.Errorf("%w: answer key must contain at least one expected answer", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(k.Answers))
	for _, ans := range k.Answers {
		if !isValidToken(ans.ID) {
			return fmt.Errorf("%w: answer ID must be non-empty without outer whitespace", ErrInvalidInput)
		}
		if _, dup := seen[ans.ID]; dup {
			return fmt.Errorf("%w: answer key contains duplicate case %q", ErrDuplicateCase, ans.ID)
		}
		seen[ans.ID] = struct{}{}
		if err := validateMatchMode(ans.MatchMode); err != nil {
			return err
		}
	}
	return nil
}

// Commitment returns the domain-separated SHA-256 commitment to the held-back AnswerKey.
func (k AnswerKey) Commitment() (string, error) {
	if err := k.Validate(); err != nil {
		return "", err
	}
	normalized := k
	normalized.Answers = slices.Clone(k.Answers)
	for i := range normalized.Answers {
		if normalized.Answers[i].MatchMode == "" {
			normalized.Answers[i].MatchMode = MatchModeExact
		}
	}
	slices.SortFunc(normalized.Answers, func(a, b ExpectedAnswer) int {
		return strings.Compare(a.ID, b.ID)
	})
	return domainDigest(domainAnswerKey, normalized)
}

// Validate checks a Suite's structural validity. When requireCommitment is true,
// AnswerKeyCommitment must be a valid sha256 digest.
func (s Suite) Validate(requireCommitment bool) error {
	if s.Schema != SuiteSchema {
		return fmt.Errorf("%w: suite schema must be %q", ErrInvalidInput, SuiteSchema)
	}
	if !isValidToken(s.SuiteID) {
		return fmt.Errorf("%w: suite_id is required without outer whitespace", ErrInvalidInput)
	}
	if !isValidToken(s.Version) {
		return fmt.Errorf("%w: suite version is required without outer whitespace", ErrInvalidInput)
	}
	if len(s.Cases) == 0 {
		return fmt.Errorf("%w: suite must contain at least one test case", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(s.Cases))
	for _, c := range s.Cases {
		if !isValidToken(c.ID) {
			return fmt.Errorf("%w: test case ID must be non-empty without outer whitespace", ErrInvalidInput)
		}
		if !isNonEmptyText(c.Prompt) {
			return fmt.Errorf("%w: test case %q prompt must be non-empty", ErrInvalidInput, c.ID)
		}
		if _, dup := seen[c.ID]; dup {
			return fmt.Errorf("%w: suite contains duplicate case %q", ErrDuplicateCase, c.ID)
		}
		seen[c.ID] = struct{}{}
	}
	if requireCommitment && !isValidSHA256Digest(s.AnswerKeyCommitment) {
		return fmt.Errorf("%w: suite answer_key_commitment must be a valid sha256 digest", ErrInvalidInput)
	}
	return nil
}

// Digest returns the domain-separated SHA-256 digest of a committed Suite.
func (s Suite) Digest() (string, error) {
	if err := s.Validate(true); err != nil {
		return "", err
	}
	return domainDigest(domainSuite, s)
}

// CommitSuite binds a blind Suite to its held-back AnswerKey by verifying exact
// 1:1 test ID coverage, computing AnswerKeyCommitment, and returning the
// committed Suite alongside its SuiteDigest.
func CommitSuite(suite Suite, key AnswerKey) (Suite, string, error) {
	if err := suite.Validate(false); err != nil {
		return Suite{}, "", err
	}
	if err := key.Validate(); err != nil {
		return Suite{}, "", err
	}
	if err := verifySuiteKeyAlignment(suite, key); err != nil {
		return Suite{}, "", err
	}
	commitment, err := key.Commitment()
	if err != nil {
		return Suite{}, "", err
	}
	committed := suite
	committed.Cases = slices.Clone(suite.Cases)
	committed.AnswerKeyCommitment = commitment

	digest, err := committed.Digest()
	if err != nil {
		return Suite{}, "", err
	}
	return committed, digest, nil
}

// Digest computes the domain-separated SHA-256 digest of a Submission.
func (sub Submission) Digest() (string, error) {
	if err := sub.Validate(); err != nil {
		return "", err
	}
	normalized := sub
	normalized.SubmittedAt = sub.SubmittedAt.UTC()
	normalized.Responses = slices.Clone(sub.Responses)
	slices.SortFunc(normalized.Responses, func(a, b SubmissionResponse) int {
		return strings.Compare(a.ID, b.ID)
	})
	return domainDigest(domainSubmission, normalized)
}

// Validate verifies structural validity and rejects duplicate case IDs in a Submission.
func (sub Submission) Validate() error {
	if sub.Schema != SubmissionSchema {
		return fmt.Errorf("%w: submission schema must be %q", ErrInvalidInput, SubmissionSchema)
	}
	if !isValidToken(sub.SuiteID) {
		return fmt.Errorf("%w: submission suite_id is required without outer whitespace", ErrInvalidInput)
	}
	if !isValidToken(sub.SuiteVersion) {
		return fmt.Errorf("%w: submission suite_version is required without outer whitespace", ErrInvalidInput)
	}
	if !isValidSHA256Digest(sub.SuiteDigest) {
		return fmt.Errorf("%w: submission suite_digest must be a valid sha256 digest", ErrInvalidInput)
	}
	if !isNonEmptyText(sub.Subject) {
		return fmt.Errorf("%w: submission subject is required", ErrInvalidInput)
	}
	if sub.SubjectKeyID != "" && !isValidToken(sub.SubjectKeyID) {
		return fmt.Errorf("%w: submission subject_key_id must not contain outer whitespace", ErrInvalidInput)
	}
	if !isNonEmptyText(sub.Model) {
		return fmt.Errorf("%w: submission model is required", ErrInvalidInput)
	}
	if !isNonEmptyText(sub.Toolchain) {
		return fmt.Errorf("%w: submission toolchain is required", ErrInvalidInput)
	}
	if sub.SubmittedAt.IsZero() {
		return fmt.Errorf("%w: submission submitted_at is required", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(sub.Responses))
	for _, r := range sub.Responses {
		if !isValidToken(r.ID) {
			return fmt.Errorf("%w: submission response ID must be non-empty without outer whitespace", ErrInvalidInput)
		}
		if _, dup := seen[r.ID]; dup {
			return fmt.Errorf("%w: submission contains duplicate case %q", ErrDuplicateCase, r.ID)
		}
		seen[r.ID] = struct{}{}
	}
	return nil
}

// GradeSubmission verifies that suite and held-back key match the suite's
// commitment, then compares submitted outputs with held-back expected answers
// by test ID. Duplicate or unknown case IDs are rejected.
func GradeSubmission(suite Suite, key AnswerKey, sub Submission) (GradeResult, error) {
	if err := suite.Validate(true); err != nil {
		return GradeResult{}, err
	}
	if err := key.Validate(); err != nil {
		return GradeResult{}, err
	}
	if err := verifySuiteKeyAlignment(suite, key); err != nil {
		return GradeResult{}, err
	}
	commitment, err := key.Commitment()
	if err != nil {
		return GradeResult{}, err
	}
	if commitment != suite.AnswerKeyCommitment {
		return GradeResult{}, fmt.Errorf("%w: expected %s, got %s", ErrCommitmentMismatch, suite.AnswerKeyCommitment, commitment)
	}
	suiteDigest, err := suite.Digest()
	if err != nil {
		return GradeResult{}, err
	}
	if err := sub.Validate(); err != nil {
		return GradeResult{}, err
	}
	if sub.SuiteID != suite.SuiteID || sub.SuiteVersion != suite.Version || sub.SuiteDigest != suiteDigest {
		return GradeResult{}, fmt.Errorf("%w: submission targets %s@%s (%s), suite is %s@%s (%s)",
			ErrSuiteMismatch, sub.SuiteID, sub.SuiteVersion, sub.SuiteDigest, suite.SuiteID, suite.Version, suiteDigest)
	}

	answersByID := make(map[string]ExpectedAnswer, len(key.Answers))
	for _, ans := range key.Answers {
		answersByID[ans.ID] = ans
	}

	responsesByID := make(map[string]string, len(sub.Responses))
	for _, r := range sub.Responses {
		if _, exists := answersByID[r.ID]; !exists {
			return GradeResult{}, fmt.Errorf("%w: submission contains unknown case %q", ErrUnknownCase, r.ID)
		}
		responsesByID[r.ID] = r.Output
	}

	caseResults := make([]CaseResult, 0, len(suite.Cases))
	score := 0
	for _, c := range suite.Cases {
		expected := answersByID[c.ID]
		output, present := responsesByID[c.ID]
		if !present {
			caseResults = append(caseResults, CaseResult{
				ID:      c.ID,
				Passed:  false,
				Missing: true,
			})
			continue
		}
		passed := compareAnswer(output, expected)
		if passed {
			score++
		}
		caseResults = append(caseResults, CaseResult{
			ID:     c.ID,
			Passed: passed,
		})
	}

	subDigest, err := sub.Digest()
	if err != nil {
		return GradeResult{}, err
	}

	return GradeResult{
		SuiteID:             suite.SuiteID,
		SuiteVersion:        suite.Version,
		SuiteDigest:         suiteDigest,
		AnswerKeyCommitment: commitment,
		SubmissionDigest:    subDigest,
		Score:               score,
		Denominator:         len(suite.Cases),
		CaseResults:         caseResults,
	}, nil
}

func verifySuiteKeyAlignment(suite Suite, key AnswerKey) error {
	if suite.SuiteID != key.SuiteID || suite.Version != key.Version {
		return fmt.Errorf("%w: suite %s@%s vs answer key %s@%s",
			ErrSuiteAnswerMismatch, suite.SuiteID, suite.Version, key.SuiteID, key.Version)
	}
	if len(suite.Cases) != len(key.Answers) {
		return fmt.Errorf("%w: suite has %d cases, answer key has %d answers",
			ErrSuiteAnswerMismatch, len(suite.Cases), len(key.Answers))
	}
	suiteIDs := make(map[string]struct{}, len(suite.Cases))
	for _, c := range suite.Cases {
		suiteIDs[c.ID] = struct{}{}
	}
	for _, a := range key.Answers {
		if _, ok := suiteIDs[a.ID]; !ok {
			return fmt.Errorf("%w: answer key contains case %q not present in suite", ErrSuiteAnswerMismatch, a.ID)
		}
	}
	return nil
}

func validateMatchMode(mode string) error {
	switch mode {
	case "", MatchModeExact, MatchModeTrimmed, MatchModeCaseInsensitive:
		return nil
	default:
		return fmt.Errorf("%w: unsupported match_mode %q", ErrInvalidInput, mode)
	}
}

func compareAnswer(got string, expected ExpectedAnswer) bool {
	mode := expected.MatchMode
	if mode == "" {
		mode = MatchModeExact
	}
	switch mode {
	case MatchModeExact:
		return got == expected.Expected
	case MatchModeTrimmed:
		return strings.TrimSpace(got) == strings.TrimSpace(expected.Expected)
	case MatchModeCaseInsensitive:
		return strings.EqualFold(strings.TrimSpace(got), strings.TrimSpace(expected.Expected))
	default:
		return false
	}
}
