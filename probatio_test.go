package probatio

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testFixture(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, Suite, AnswerKey, Submission, string, time.Time) {
	t.Helper()

	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}

	rawSuite := Suite{
		Schema:      SuiteSchema,
		SuiteID:     "agent-basics",
		Version:     "1.2.0",
		Description: "Deterministic blind qualification suite",
		Cases: []ChallengeCase{
			{ID: "t1", Prompt: "Exact echo"},
			{ID: "t2", Prompt: "Trimmed echo"},
			{ID: "t3", Prompt: "Case-insensitive echo"},
			{ID: "t4", Prompt: "Deliberate miss"},
		},
	}

	answerKey := AnswerKey{
		Schema:  AnswerKeySchema,
		SuiteID: rawSuite.SuiteID,
		Version: rawSuite.Version,
		Nonce:   "suite-nonce-0123456789abcdef",
		Answers: []ExpectedAnswer{
			{ID: "t3", Expected: "Valid", MatchMode: MatchModeCaseInsensitive},
			{ID: "t1", Expected: "alpha", MatchMode: MatchModeExact},
			{ID: "t4", Expected: "delta", MatchMode: MatchModeExact},
			{ID: "t2", Expected: "beta", MatchMode: MatchModeTrimmed},
		},
	}

	committed, suiteDigest, err := CommitSuite(rawSuite, answerKey)
	if err != nil {
		t.Fatalf("CommitSuite: %v", err)
	}

	now := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)
	sub := Submission{
		Schema:       SubmissionSchema,
		SuiteID:      committed.SuiteID,
		SuiteVersion: committed.Version,
		SuiteDigest:  suiteDigest,
		Subject:      "agent-builder-7",
		Model:        "model-test-1",
		Toolchain:    "go1.26+sandbox-v1",
		SubmittedAt:  now,
		Responses: []SubmissionResponse{
			{ID: "t1", Output: "alpha"},
			{ID: "t2", Output: "  beta \n"},
			{ID: "t3", Output: "  VALID "},
			{ID: "t4", Output: "wrong"},
		},
	}

	return pub, priv, committed, answerKey, sub, suiteDigest, now
}

func signRawClaims(t *testing.T, priv ed25519.PrivateKey, claims CredentialClaims) Credential {
	t.Helper()
	input, err := credentialSigningBytes(claims)
	if err != nil {
		t.Fatalf("credentialSigningBytes: %v", err)
	}
	sig := ed25519.Sign(priv, input)
	return Credential{
		Claims:    claims,
		Algorithm: AlgorithmEd25519,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
}

func TestCommitGradeIssueVerifyHappyPath(t *testing.T) {
	pub, priv, suite, key, sub, suiteDigest, now := testFixture(t)

	cred, grade, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-independent",
		PrivateKey: priv,
		Context:    "routing-staging-v1",
		IssuedAt:   now,
		TTL:        12 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueCredential: %v", err)
	}
	if grade.Score != 3 || grade.Denominator != 4 {
		t.Fatalf("unexpected score %d/%d, want 3/4", grade.Score, grade.Denominator)
	}
	if cred.Claims.Score != 3 || cred.Claims.Denominator != 4 {
		t.Fatalf("credential score mismatch: %d/%d", cred.Claims.Score, cred.Claims.Denominator)
	}
	if !cred.Claims.HighStakesProhibited || cred.Claims.UseNotice == "" {
		t.Fatalf("expected non-high-stakes marker on issued credential")
	}

	// Ensure strict JSON round-trip preserves exact signature verification.
	encoded, err := json.Marshal(cred)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded Credential
	if err := UnmarshalStrict(encoded, &decoded); err != nil {
		t.Fatalf("UnmarshalStrict: %v", err)
	}

	err = VerifyCredential(decoded, VerifyOptions{
		PinnedPublicKey:      pub,
		ExpectedSubject:      "agent-builder-7",
		ExpectedSuiteDigest:  suiteDigest,
		ExpectedContext:      "routing-staging-v1",
		ExpectedIssuer:       "assessor-independent",
		ExpectedSuiteID:      suite.SuiteID,
		ExpectedSuiteVersion: suite.Version,
		ExpectedModel:        "model-test-1",
		ExpectedToolchain:    "go1.26+sandbox-v1",
		MinScore:             3,
		MinScoreRatio:        0.75,
		Now:                  now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("VerifyCredential failed on valid credential: %v", err)
	}
}

func TestAnswerKeyCommitmentOrderIndependenceAndSensitivity(t *testing.T) {
	_, _, _, key, _, _, _ := testFixture(t)
	c1, err := key.Commitment()
	if err != nil {
		t.Fatalf("Commitment: %v", err)
	}

	reordered := key
	reordered.Answers = []ExpectedAnswer{
		key.Answers[3],
		key.Answers[2],
		key.Answers[1],
		key.Answers[0],
	}
	c2, err := reordered.Commitment()
	if err != nil {
		t.Fatalf("Commitment reordered: %v", err)
	}
	if c1 != c2 {
		t.Fatalf("expected order-independent commitment, got %s vs %s", c1, c2)
	}

	mutated := key
	mutated.Answers = append([]ExpectedAnswer{}, key.Answers...)
	mutated.Answers[0].Expected = "mutated"
	c3, err := mutated.Commitment()
	if err != nil {
		t.Fatalf("Commitment mutated: %v", err)
	}
	if c1 == c3 {
		t.Fatalf("expected mutated answer to change commitment")
	}
}

func TestMissingSubmissionResponseScoresZero(t *testing.T) {
	_, _, suite, key, sub, _, _ := testFixture(t)
	sub.Responses = sub.Responses[:2] // Omit t3 and t4.

	grade, err := GradeSubmission(suite, key, sub)
	if err != nil {
		t.Fatalf("GradeSubmission: %v", err)
	}
	if grade.Score != 2 || grade.Denominator != 4 {
		t.Fatalf("got %d/%d, want 2/4", grade.Score, grade.Denominator)
	}
	if !grade.CaseResults[2].Missing || !grade.CaseResults[3].Missing {
		t.Fatalf("expected missing flags on omitted cases: %+v", grade.CaseResults)
	}
}

func TestRejectSelfAssessment(t *testing.T) {
	pub, priv, suite, key, sub, suiteDigest, now := testFixture(t)
	keyID, err := KeyID(pub)
	if err != nil {
		t.Fatalf("KeyID: %v", err)
	}

	// 1. Same identity (case-insensitive / whitespace) at IssueCredential.
	_, _, err = IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "  AGENT-BUILDER-7 ",
		PrivateKey: priv,
		Context:    "ctx",
		IssuedAt:   now,
		TTL:        time.Hour,
	})
	if !errors.Is(err, ErrSelfAssessment) {
		t.Fatalf("expected ErrSelfAssessment for matching identity, got %v", err)
	}

	// 2. Same public key passed via IssueOptions.SubjectPublicKey.
	_, _, err = IssueCredential(suite, key, sub, IssueOptions{
		Issuer:           "independent-name",
		PrivateKey:       priv,
		SubjectPublicKey: pub,
		Context:          "ctx",
		IssuedAt:         now,
		TTL:              time.Hour,
	})
	if !errors.Is(err, ErrSelfAssessment) {
		t.Fatalf("expected ErrSelfAssessment for matching subject public key, got %v", err)
	}

	// 3. Same key ID embedded in submission.
	sameKeySub := sub
	sameKeySub.SubjectKeyID = keyID
	_, _, err = IssueCredential(suite, key, sameKeySub, IssueOptions{
		Issuer:     "independent-name",
		PrivateKey: priv,
		Context:    "ctx",
		IssuedAt:   now,
		TTL:        time.Hour,
	})
	if !errors.Is(err, ErrSelfAssessment) {
		t.Fatalf("expected ErrSelfAssessment for matching subject_key_id, got %v", err)
	}

	// 4. Rogue self-signed credential caught at VerifyCredential (identity match).
	rogueClaims := CredentialClaims{
		Schema:               CredentialSchema,
		CredentialID:         "cred-rogue-1",
		Issuer:               sub.Subject,
		IssuerKeyID:          keyID,
		Subject:              sub.Subject,
		Model:                sub.Model,
		Toolchain:            sub.Toolchain,
		Context:              "ctx",
		SuiteID:              suite.SuiteID,
		SuiteVersion:         suite.Version,
		SuiteDigest:          suiteDigest,
		AnswerKeyCommitment:  suite.AnswerKeyCommitment,
		SubmissionDigest:     suiteDigest,
		Score:                4,
		Denominator:          4,
		IssuedAt:             now,
		NotBefore:            now,
		ExpiresAt:            now.Add(time.Hour),
		HighStakesProhibited: true,
		UseNotice:            DefaultUseNotice,
	}
	rogueCred := signRawClaims(t, priv, rogueClaims)
	err = VerifyCredential(rogueCred, VerifyOptions{
		PinnedPublicKey:     pub,
		ExpectedSubject:     sub.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     "ctx",
		Now:                 now.Add(time.Minute),
	})
	if !errors.Is(err, ErrSelfAssessment) {
		t.Fatalf("expected VerifyCredential ErrSelfAssessment on rogue identity match, got %v", err)
	}

	// 5. Rogue credential where subject_key_id matches pinned assessor key ID.
	rogueClaims.Issuer = "other-name"
	rogueClaims.SubjectKeyID = keyID
	rogueKeyCred := signRawClaims(t, priv, rogueClaims)
	err = VerifyCredential(rogueKeyCred, VerifyOptions{
		PinnedPublicKey:     pub,
		ExpectedSubject:     sub.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     "ctx",
		Now:                 now.Add(time.Minute),
	})
	if !errors.Is(err, ErrSelfAssessment) {
		t.Fatalf("expected VerifyCredential ErrSelfAssessment on matching key ID, got %v", err)
	}
}

func TestRejectReplayAcrossContextsAndBindings(t *testing.T) {
	pub, priv, suite, key, sub, suiteDigest, now := testFixture(t)

	cred, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: priv,
		Context:    "staging-review",
		IssuedAt:   now,
		TTL:        time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueCredential: %v", err)
	}

	baseOpts := VerifyOptions{
		PinnedPublicKey:     pub,
		ExpectedSubject:     sub.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     "staging-review",
		Now:                 now.Add(time.Minute),
	}

	// Context replay.
	ctxOpts := baseOpts
	ctxOpts.ExpectedContext = "production-deploy"
	if err := VerifyCredential(cred, ctxOpts); !errors.Is(err, ErrContextMismatch) {
		t.Fatalf("expected ErrContextMismatch, got %v", err)
	}

	// Wrong subject.
	subjOpts := baseOpts
	subjOpts.ExpectedSubject = "agent-impostor"
	if err := VerifyCredential(cred, subjOpts); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatalf("expected ErrSubjectMismatch, got %v", err)
	}

	// Wrong suite digest.
	suiteOpts := baseOpts
	suiteOpts.ExpectedSuiteDigest = "sha256:" + strings.Repeat("0", 64)
	if err := VerifyCredential(cred, suiteOpts); !errors.Is(err, ErrSuiteMismatch) {
		t.Fatalf("expected ErrSuiteMismatch, got %v", err)
	}

	// Score below threshold.
	scoreOpts := baseOpts
	scoreOpts.MinScore = 4
	if err := VerifyCredential(cred, scoreOpts); !errors.Is(err, ErrScoreBelowThreshold) {
		t.Fatalf("expected ErrScoreBelowThreshold, got %v", err)
	}

	// Wrong pinned public key.
	otherPub, _, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	keyOpts := baseOpts
	keyOpts.PinnedPublicKey = otherPub
	if err := VerifyCredential(cred, keyOpts); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for wrong pinned key, got %v", err)
	}
}

func TestRejectTampering(t *testing.T) {
	pub, priv, suite, key, sub, suiteDigest, now := testFixture(t)

	cred, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: priv,
		Context:    "ctx-1",
		IssuedAt:   now,
		TTL:        2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueCredential: %v", err)
	}

	opts := VerifyOptions{
		PinnedPublicKey:     pub,
		ExpectedSubject:     sub.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     "ctx-1",
		Now:                 now.Add(time.Minute),
	}

	mutations := []struct {
		name   string
		mutate func(*Credential)
	}{
		{"score", func(c *Credential) { c.Claims.Score = 4 }},
		{"denominator", func(c *Credential) { c.Claims.Denominator = 3 }},
		{"subject", func(c *Credential) { c.Claims.Subject = "other-agent" }},
		{"model", func(c *Credential) { c.Claims.Model = "upgraded-model" }},
		{"toolchain", func(c *Credential) { c.Claims.Toolchain = "other-toolchain" }},
		{"context", func(c *Credential) { c.Claims.Context = "other-ctx" }},
		{"expires_at", func(c *Credential) { c.Claims.ExpiresAt = c.Claims.ExpiresAt.Add(time.Hour) }},
		{"high_stakes_flag", func(c *Credential) { c.Claims.HighStakesProhibited = false }},
		{"signature_bitflip", func(c *Credential) {
			raw, _ := base64.StdEncoding.DecodeString(c.Signature)
			raw[0] ^= 0x01
			c.Signature = base64.StdEncoding.EncodeToString(raw)
		}},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			bad := cred
			tc.mutate(&bad)
			err := VerifyCredential(bad, opts)
			if !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("tampering %s: expected ErrInvalidSignature, got %v", tc.name, err)
			}
		})
	}
}

func TestRejectInvalidTimeRangesAndExpiry(t *testing.T) {
	pub, priv, suite, key, sub, suiteDigest, now := testFixture(t)

	// Zero TTL / no ExpiresAt.
	if _, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: priv,
		Context:    "ctx",
		IssuedAt:   now,
	}); !errors.Is(err, ErrInvalidTimeRange) {
		t.Fatalf("expected ErrInvalidTimeRange for zero TTL, got %v", err)
	}

	// Negative TTL.
	if _, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: priv,
		Context:    "ctx",
		IssuedAt:   now,
		TTL:        -time.Minute,
	}); !errors.Is(err, ErrInvalidTimeRange) {
		t.Fatalf("expected ErrInvalidTimeRange for negative TTL, got %v", err)
	}

	// ExpiresAt <= NotBefore.
	if _, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: priv,
		Context:    "ctx",
		IssuedAt:   now,
		NotBefore:  now.Add(time.Hour),
		ExpiresAt:  now.Add(time.Hour),
	}); !errors.Is(err, ErrInvalidTimeRange) {
		t.Fatalf("expected ErrInvalidTimeRange for expires_at == not_before, got %v", err)
	}

	// NotBefore < IssuedAt.
	if _, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: priv,
		Context:    "ctx",
		IssuedAt:   now,
		NotBefore:  now.Add(-time.Minute),
		ExpiresAt:  now.Add(time.Hour),
	}); !errors.Is(err, ErrInvalidTimeRange) {
		t.Fatalf("expected ErrInvalidTimeRange for not_before < issued_at, got %v", err)
	}

	// Validity exceeds DefaultMaxValidity.
	if _, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: priv,
		Context:    "ctx",
		IssuedAt:   now,
		TTL:        DefaultMaxValidity + time.Hour,
	}); !errors.Is(err, ErrInvalidTimeRange) {
		t.Fatalf("expected ErrInvalidTimeRange for excessive TTL, got %v", err)
	}

	// Valid future-dated credential: test not-yet-valid and expired boundaries.
	cred, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: priv,
		Context:    "ctx",
		IssuedAt:   now,
		NotBefore:  now.Add(10 * time.Minute),
		TTL:        time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueCredential future nbf: %v", err)
	}

	baseOpts := VerifyOptions{
		PinnedPublicKey:     pub,
		ExpectedSubject:     sub.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     "ctx",
	}

	earlyOpts := baseOpts
	earlyOpts.Now = now.Add(5 * time.Minute)
	if err := VerifyCredential(cred, earlyOpts); !errors.Is(err, ErrCredentialNotYetValid) {
		t.Fatalf("expected ErrCredentialNotYetValid, got %v", err)
	}

	exactExpiryOpts := baseOpts
	exactExpiryOpts.Now = cred.Claims.ExpiresAt
	if err := VerifyCredential(cred, exactExpiryOpts); !errors.Is(err, ErrCredentialExpired) {
		t.Fatalf("expected ErrCredentialExpired at exact expiry, got %v", err)
	}

	// Rogue credential signed with inverted timestamps rejected at Verify.
	keyID, _ := KeyID(pub)
	rogueCred := signRawClaims(t, priv, CredentialClaims{
		Schema:               CredentialSchema,
		CredentialID:         "cred-bad-time",
		Issuer:               "assessor-1",
		IssuerKeyID:          keyID,
		Subject:              sub.Subject,
		Model:                sub.Model,
		Toolchain:            sub.Toolchain,
		Context:              "ctx",
		SuiteID:              suite.SuiteID,
		SuiteVersion:         suite.Version,
		SuiteDigest:          suiteDigest,
		AnswerKeyCommitment:  suite.AnswerKeyCommitment,
		SubmissionDigest:     suiteDigest,
		Score:                3,
		Denominator:          4,
		IssuedAt:             now,
		NotBefore:            now.Add(2 * time.Hour),
		ExpiresAt:            now.Add(time.Hour),
		HighStakesProhibited: true,
		UseNotice:            DefaultUseNotice,
	})
	if err := VerifyCredential(rogueCred, VerifyOptions{
		PinnedPublicKey:     pub,
		ExpectedSubject:     sub.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     "ctx",
		Now:                 now.Add(90 * time.Minute),
	}); !errors.Is(err, ErrInvalidTimeRange) {
		t.Fatalf("expected ErrInvalidTimeRange on rogue inverted window, got %v", err)
	}
}

func TestRejectDuplicateCasesAndIntegrityViolations(t *testing.T) {
	_, _, suite, key, sub, _, _ := testFixture(t)

	// Duplicate case in suite.
	dupSuite := suite
	dupSuite.Cases = append([]ChallengeCase{}, suite.Cases...)
	dupSuite.Cases = append(dupSuite.Cases, ChallengeCase{ID: "t1", Prompt: "duplicate"})
	if _, _, err := CommitSuite(dupSuite, key); !errors.Is(err, ErrDuplicateCase) {
		t.Fatalf("expected ErrDuplicateCase for suite, got %v", err)
	}

	// Duplicate case in answer key.
	dupKey := key
	dupKey.Answers = append([]ExpectedAnswer{}, key.Answers...)
	dupKey.Answers = append(dupKey.Answers, ExpectedAnswer{ID: "t1", Expected: "alpha"})
	if _, _, err := CommitSuite(suite, dupKey); !errors.Is(err, ErrDuplicateCase) {
		t.Fatalf("expected ErrDuplicateCase for answer key, got %v", err)
	}

	// Duplicate case in submission.
	dupSub := sub
	dupSub.Responses = append([]SubmissionResponse{}, sub.Responses...)
	dupSub.Responses = append(dupSub.Responses, SubmissionResponse{ID: "t1", Output: "alpha"})
	if _, err := GradeSubmission(suite, key, dupSub); !errors.Is(err, ErrDuplicateCase) {
		t.Fatalf("expected ErrDuplicateCase for submission, got %v", err)
	}

	// Unknown case in submission.
	unknownSub := sub
	unknownSub.Responses = append([]SubmissionResponse{}, sub.Responses...)
	unknownSub.Responses = append(unknownSub.Responses, SubmissionResponse{ID: "t999", Output: "extra"})
	if _, err := GradeSubmission(suite, key, unknownSub); !errors.Is(err, ErrUnknownCase) {
		t.Fatalf("expected ErrUnknownCase for submission, got %v", err)
	}

	// Held-back answer key modified after CommitSuite.
	tamperedKey := key
	tamperedKey.Answers = append([]ExpectedAnswer{}, key.Answers...)
	tamperedKey.Answers[0].Expected = "moved-goalpost"
	if _, err := GradeSubmission(suite, tamperedKey, sub); !errors.Is(err, ErrCommitmentMismatch) {
		t.Fatalf("expected ErrCommitmentMismatch, got %v", err)
	}
}

func TestRejectHighStakesBypassAndInvalidScore(t *testing.T) {
	pub, priv, suite, _, sub, suiteDigest, now := testFixture(t)
	keyID, _ := KeyID(pub)

	baseClaims := CredentialClaims{
		Schema:               CredentialSchema,
		CredentialID:         "cred-rogue-2",
		Issuer:               "assessor-1",
		IssuerKeyID:          keyID,
		Subject:              sub.Subject,
		Model:                sub.Model,
		Toolchain:            sub.Toolchain,
		Context:              "ctx",
		SuiteID:              suite.SuiteID,
		SuiteVersion:         suite.Version,
		SuiteDigest:          suiteDigest,
		AnswerKeyCommitment:  suite.AnswerKeyCommitment,
		SubmissionDigest:     suiteDigest,
		Score:                3,
		Denominator:          4,
		IssuedAt:             now,
		NotBefore:            now,
		ExpiresAt:            now.Add(time.Hour),
		HighStakesProhibited: false, // Attempt to bypass experimental-only boundary.
		UseNotice:            DefaultUseNotice,
	}

	opts := VerifyOptions{
		PinnedPublicKey:     pub,
		ExpectedSubject:     sub.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     "ctx",
		Now:                 now.Add(time.Minute),
	}

	if err := VerifyCredential(signRawClaims(t, priv, baseClaims), opts); !errors.Is(err, ErrHighStakesProhibited) {
		t.Fatalf("expected ErrHighStakesProhibited, got %v", err)
	}

	badScoreClaims := baseClaims
	badScoreClaims.HighStakesProhibited = true
	badScoreClaims.Score = 5
	badScoreClaims.Denominator = 4
	if err := VerifyCredential(signRawClaims(t, priv, badScoreClaims), opts); !errors.Is(err, ErrInvalidScore) {
		t.Fatalf("expected ErrInvalidScore, got %v", err)
	}
}

func TestKeyPEMRoundTripAndStrictJSON(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	privPEM, err := EncodePrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM: %v", err)
	}
	pubPEM, err := EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM: %v", err)
	}

	parsedPriv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	parsedPub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}
	if !parsedPriv.Equal(priv) || !parsedPub.Equal(pub) {
		t.Fatalf("round-tripped keys do not match originals")
	}

	var s Suite
	if err := UnmarshalStrict([]byte(`{"schema":"probatio.suite/v1","unknown":true}`), &s); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unknown JSON field, got %v", err)
	}
	if err := UnmarshalStrict([]byte(`{"schema":"probatio.suite/v1"}{"extra":1}`), &s); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for trailing JSON, got %v", err)
	}
	if err := UnmarshalStrict([]byte(`{"schema":"probatio.suite/v1","suite_id":"a","suite_id":"b"}`), &s); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for duplicate JSON key, got %v", err)
	}
	if err := UnmarshalStrict([]byte(`{"schema":"probatio.suite/v1","suite_id":"a","Suite_ID":"b"}`), &s); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for case-variant duplicate JSON key, got %v", err)
	}
}

func TestVerifySubjectKeyBindingFailClosed(t *testing.T) {
	assessorPub, assessorPriv, suite, key, sub, suiteDigest, now := testFixture(t)
	assessorKeyID, err := KeyID(assessorPub)
	if err != nil {
		t.Fatalf("KeyID(assessor): %v", err)
	}

	subjPubA, _, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair A: %v", err)
	}
	subjKeyIDA, err := KeyID(subjPubA)
	if err != nil {
		t.Fatalf("KeyID A: %v", err)
	}

	subjPubB, _, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair B: %v", err)
	}
	subjKeyIDB, err := KeyID(subjPubB)
	if err != nil {
		t.Fatalf("KeyID B: %v", err)
	}

	// 1. Credential issued WITHOUT SubjectPublicKey / subject_key_id must fail
	// closed whenever VerifyOptions.SubjectKeyID is requested.
	unboundCred, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:     "assessor-1",
		PrivateKey: assessorPriv,
		Context:    "ctx-1",
		IssuedAt:   now,
		TTL:        time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueCredential unbound: %v", err)
	}

	baseOpts := VerifyOptions{
		PinnedPublicKey:     assessorPub,
		ExpectedSubject:     sub.Subject,
		ExpectedSuiteDigest: suiteDigest,
		ExpectedContext:     "ctx-1",
		Now:                 now.Add(time.Minute),
	}

	optsA := baseOpts
	optsA.SubjectKeyID = subjKeyIDA
	if err := VerifyCredential(unboundCred, optsA); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatalf("unbound credential + SubjectKeyID A: expected ErrSubjectMismatch, got %v", err)
	}

	optsB := baseOpts
	optsB.SubjectKeyID = subjKeyIDB
	if err := VerifyCredential(unboundCred, optsB); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatalf("unbound credential + SubjectKeyID B: expected ErrSubjectMismatch, got %v", err)
	}

	optsAssessor := baseOpts
	optsAssessor.SubjectKeyID = assessorKeyID
	if err := VerifyCredential(unboundCred, optsAssessor); !errors.Is(err, ErrSelfAssessment) {
		t.Fatalf("unbound credential + assessor SubjectKeyID: expected ErrSelfAssessment, got %v", err)
	}

	optsWhitespace := baseOpts
	optsWhitespace.SubjectKeyID = "   "
	if err := VerifyCredential(unboundCred, optsWhitespace); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("whitespace-only SubjectKeyID: expected ErrInvalidInput, got %v", err)
	}

	// 2. Credential issued WITH SubjectPublicKey A passes for key A (including
	// case-insensitive match), fails for key B, and rejects assessor key ID.
	boundCred, _, err := IssueCredential(suite, key, sub, IssueOptions{
		Issuer:           "assessor-1",
		PrivateKey:       assessorPriv,
		SubjectPublicKey: subjPubA,
		Context:          "ctx-1",
		IssuedAt:         now,
		TTL:              time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueCredential bound: %v", err)
	}
	if err := VerifyCredential(boundCred, optsA); err != nil {
		t.Fatalf("bound credential + matching SubjectKeyID A failed: %v", err)
	}
	optsAUpper := baseOpts
	optsAUpper.SubjectKeyID = strings.ToUpper(subjKeyIDA)
	if err := VerifyCredential(boundCred, optsAUpper); err != nil {
		t.Fatalf("bound credential + uppercase matching SubjectKeyID A failed: %v", err)
	}
	if err := VerifyCredential(boundCred, optsB); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatalf("bound credential + different SubjectKeyID B: expected ErrSubjectMismatch, got %v", err)
	}
	if err := VerifyCredential(boundCred, optsAssessor); !errors.Is(err, ErrSelfAssessment) {
		t.Fatalf("bound credential + assessor SubjectKeyID: expected ErrSelfAssessment, got %v", err)
	}
}

func TestRequirePresentNonNullExpectedAndOutput(t *testing.T) {
	badAnswerKeys := []struct {
		name string
		raw  string
	}{
		{
			name: "missing_expected",
			raw:  `{"schema":"probatio.answer-key/v1","suite_id":"s1","version":"1.0.0","nonce":"nonce-0123456789abcdef","answers":[{"id":"c1"}]}`,
		},
		{
			name: "null_expected",
			raw:  `{"schema":"probatio.answer-key/v1","suite_id":"s1","version":"1.0.0","nonce":"nonce-0123456789abcdef","answers":[{"id":"c1","expected":null}]}`,
		},
		{
			name: "null_answer_element",
			raw:  `{"schema":"probatio.answer-key/v1","suite_id":"s1","version":"1.0.0","nonce":"nonce-0123456789abcdef","answers":[null]}`,
		},
		{
			name: "unknown_answer_field",
			raw:  `{"schema":"probatio.answer-key/v1","suite_id":"s1","version":"1.0.0","nonce":"nonce-0123456789abcdef","answers":[{"id":"c1","expected":"ok","extra":true}]}`,
		},
		{
			name: "missing_id",
			raw:  `{"schema":"probatio.answer-key/v1","suite_id":"s1","version":"1.0.0","nonce":"nonce-0123456789abcdef","answers":[{"expected":"ok"}]}`,
		},
	}

	for _, tc := range badAnswerKeys {
		t.Run("answer_key/"+tc.name, func(t *testing.T) {
			var k AnswerKey
			if err := UnmarshalStrict([]byte(tc.raw), &k); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("UnmarshalStrict %s: expected ErrInvalidInput, got %v", tc.name, err)
			}
			var k2 AnswerKey
			if err := json.Unmarshal([]byte(tc.raw), &k2); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("json.Unmarshal %s: expected ErrInvalidInput, got %v", tc.name, err)
			}
		})
	}

	dummyDigest := "sha256:" + strings.Repeat("a", 64)
	badSubmissions := []struct {
		name string
		raw  string
	}{
		{
			name: "missing_output",
			raw:  `{"schema":"probatio.submission/v1","suite_id":"s1","suite_version":"1.0.0","suite_digest":"` + dummyDigest + `","subject":"a1","model":"m1","toolchain":"t1","submitted_at":"2026-12-13T21:00:00Z","responses":[{"id":"c1"}]}`,
		},
		{
			name: "null_output",
			raw:  `{"schema":"probatio.submission/v1","suite_id":"s1","suite_version":"1.0.0","suite_digest":"` + dummyDigest + `","subject":"a1","model":"m1","toolchain":"t1","submitted_at":"2026-12-13T21:00:00Z","responses":[{"id":"c1","output":null}]}`,
		},
		{
			name: "null_response_element",
			raw:  `{"schema":"probatio.submission/v1","suite_id":"s1","suite_version":"1.0.0","suite_digest":"` + dummyDigest + `","subject":"a1","model":"m1","toolchain":"t1","submitted_at":"2026-12-13T21:00:00Z","responses":[null]}`,
		},
		{
			name: "unknown_response_field",
			raw:  `{"schema":"probatio.submission/v1","suite_id":"s1","suite_version":"1.0.0","suite_digest":"` + dummyDigest + `","subject":"a1","model":"m1","toolchain":"t1","submitted_at":"2026-12-13T21:00:00Z","responses":[{"id":"c1","output":"ok","extra":1}]}`,
		},
		{
			name: "missing_id",
			raw:  `{"schema":"probatio.submission/v1","suite_id":"s1","suite_version":"1.0.0","suite_digest":"` + dummyDigest + `","subject":"a1","model":"m1","toolchain":"t1","submitted_at":"2026-12-13T21:00:00Z","responses":[{"output":"ok"}]}`,
		},
	}

	for _, tc := range badSubmissions {
		t.Run("submission/"+tc.name, func(t *testing.T) {
			var s Submission
			if err := UnmarshalStrict([]byte(tc.raw), &s); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("UnmarshalStrict %s: expected ErrInvalidInput, got %v", tc.name, err)
			}
			var s2 Submission
			if err := json.Unmarshal([]byte(tc.raw), &s2); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("json.Unmarshal %s: expected ErrInvalidInput, got %v", tc.name, err)
			}
		})
	}

	// Explicit empty strings ("expected": "" and "output": "") must remain valid
	// and grade cleanly when intentionally specified.
	rawSuite := Suite{
		Schema:  SuiteSchema,
		SuiteID: "empty-expected-suite",
		Version: "1.0.0",
		Cases: []ChallengeCase{
			{ID: "c1", Prompt: "Return empty string if no violations exist."},
		},
	}
	var key AnswerKey
	if err := UnmarshalStrict([]byte(`{
		"schema":"probatio.answer-key/v1",
		"suite_id":"empty-expected-suite",
		"version":"1.0.0",
		"nonce":"nonce-empty-expected-0123456789",
		"answers":[{"id":"c1","expected":"","match_mode":"exact"}]
	}`), &key); err != nil {
		t.Fatalf("explicit empty expected should decode: %v", err)
	}
	committed, digest, err := CommitSuite(rawSuite, key)
	if err != nil {
		t.Fatalf("CommitSuite explicit empty: %v", err)
	}
	var sub Submission
	if err := UnmarshalStrict([]byte(`{
		"schema":"probatio.submission/v1",
		"suite_id":"empty-expected-suite",
		"suite_version":"1.0.0",
		"suite_digest":"`+digest+`",
		"subject":"agent-1",
		"model":"model-1",
		"toolchain":"go1.26",
		"submitted_at":"2026-12-13T21:00:00Z",
		"responses":[{"id":"c1","output":""}]
	}`), &sub); err != nil {
		t.Fatalf("explicit empty output should decode: %v", err)
	}
	grade, err := GradeSubmission(committed, key, sub)
	if err != nil {
		t.Fatalf("GradeSubmission explicit empty: %v", err)
	}
	if grade.Score != 1 || grade.Denominator != 1 {
		t.Fatalf("got score %d/%d, want 1/1 for explicit empty strings", grade.Score, grade.Denominator)
	}
}

func TestRunDemo(t *testing.T) {
	report, err := RunDemo()
	if err != nil {
		t.Fatalf("RunDemo returned error: %v", err)
	}
	if report.Schema != AgentReportSchema || report.Project != "probatio" || report.Status != StatusOK {
		t.Fatalf("unexpected report header: %+v", report)
	}
	if strings.TrimSpace(report.Summary) == "" {
		t.Fatalf("expected non-empty summary")
	}
	res, ok := report.Result.(DemoResult)
	if !ok {
		t.Fatalf("expected DemoResult payload, got %T", report.Result)
	}
	if !res.Verified || !res.HighStakesBlocked || res.Score != 3 || res.Denominator != 4 {
		t.Fatalf("unexpected DemoResult: %+v", res)
	}
	neg := res.NegativeChecks
	if !neg.SelfAssessmentRejected || !neg.ContextReplayRejected || !neg.TamperingRejected || !neg.InvalidTimeRangeRejected || !neg.DuplicateCaseRejected {
		t.Fatalf("expected all negative checks to pass: %+v", neg)
	}
}
