package probatio

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// IssueOptions configures independent Ed25519 credential issuance.
type IssueOptions struct {
	Issuer           string
	PrivateKey       ed25519.PrivateKey
	Context          string
	CredentialID     string
	SubjectPublicKey ed25519.PublicKey
	IssuedAt         time.Time
	NotBefore        time.Time
	ExpiresAt        time.Time
	TTL              time.Duration
	MaxValidity      time.Duration
}

// VerifyOptions configures independent credential verification against a pinned
// assessor key, expected subject, expected suite digest, and expected context.
type VerifyOptions struct {
	PinnedPublicKey      ed25519.PublicKey
	ExpectedSubject      string
	ExpectedSuiteDigest  string
	ExpectedContext      string
	ExpectedIssuer       string
	ExpectedSuiteID      string
	ExpectedSuiteVersion string
	ExpectedModel        string
	ExpectedToolchain    string
	SubjectKeyID         string
	MinScore             int
	MinScoreRatio        float64
	Now                  time.Time
	MaxValidity          time.Duration
}

// IssueCredential grades a blind submission against held-back expected answers
// and signs a time-limited Ed25519 credential binding subject, model,
// toolchain, context, suite digest, score, and denominator.
func IssueCredential(suite Suite, key AnswerKey, sub Submission, opts IssueOptions) (Credential, GradeResult, error) {
	if !isNonEmptyText(opts.Issuer) {
		return Credential{}, GradeResult{}, fmt.Errorf("%w: issuer is required", ErrInvalidInput)
	}
	if len(opts.PrivateKey) != ed25519.PrivateKeySize {
		return Credential{}, GradeResult{}, fmt.Errorf("%w: explicit Ed25519 private key is required", ErrInvalidInput)
	}
	if !isNonEmptyText(opts.Context) {
		return Credential{}, GradeResult{}, fmt.Errorf("%w: context is required", ErrInvalidInput)
	}

	pub := opts.PrivateKey.Public().(ed25519.PublicKey)
	issuerKeyID, err := KeyID(pub)
	if err != nil {
		return Credential{}, GradeResult{}, err
	}

	grade, err := GradeSubmission(suite, key, sub)
	if err != nil {
		return Credential{}, GradeResult{}, err
	}

	subjectKeyID := strings.TrimSpace(sub.SubjectKeyID)
	if len(opts.SubjectPublicKey) > 0 {
		if len(opts.SubjectPublicKey) != ed25519.PublicKeySize {
			return Credential{}, GradeResult{}, fmt.Errorf("%w: invalid subject public key length", ErrInvalidInput)
		}
		if bytes.Equal(opts.SubjectPublicKey, pub) {
			return Credential{}, GradeResult{}, fmt.Errorf("%w: assessor key matches subject key", ErrSelfAssessment)
		}
		derivedSubjectKeyID, err := KeyID(opts.SubjectPublicKey)
		if err != nil {
			return Credential{}, GradeResult{}, err
		}
		if subjectKeyID != "" && !strings.EqualFold(subjectKeyID, derivedSubjectKeyID) {
			return Credential{}, GradeResult{}, fmt.Errorf("%w: submission subject_key_id disagrees with SubjectPublicKey", ErrInvalidInput)
		}
		subjectKeyID = derivedSubjectKeyID
	}

	if err := checkNoSelfAssessment(opts.Issuer, sub.Subject, issuerKeyID, subjectKeyID); err != nil {
		return Credential{}, GradeResult{}, err
	}

	issuedAt := opts.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = time.Now().UTC()
	} else {
		issuedAt = issuedAt.UTC()
	}

	notBefore := opts.NotBefore
	if notBefore.IsZero() {
		notBefore = issuedAt
	} else {
		notBefore = notBefore.UTC()
	}

	expiresAt := opts.ExpiresAt
	if expiresAt.IsZero() {
		if opts.TTL <= 0 {
			return Credential{}, GradeResult{}, fmt.Errorf("%w: positive TTL or explicit ExpiresAt is required", ErrInvalidTimeRange)
		}
		expiresAt = notBefore.Add(opts.TTL)
	} else {
		expiresAt = expiresAt.UTC()
	}

	maxValidity := opts.MaxValidity
	if maxValidity <= 0 {
		maxValidity = DefaultMaxValidity
	}
	if err := validateTimeRange(issuedAt, notBefore, expiresAt, maxValidity); err != nil {
		return Credential{}, GradeResult{}, err
	}

	credID := strings.TrimSpace(opts.CredentialID)
	if credID == "" {
		credID, err = randomCredentialID()
		if err != nil {
			return Credential{}, GradeResult{}, err
		}
	}

	claims := CredentialClaims{
		Schema:               CredentialSchema,
		CredentialID:         credID,
		Issuer:               strings.TrimSpace(opts.Issuer),
		IssuerKeyID:          issuerKeyID,
		Subject:              strings.TrimSpace(sub.Subject),
		SubjectKeyID:         subjectKeyID,
		Model:                strings.TrimSpace(sub.Model),
		Toolchain:            strings.TrimSpace(sub.Toolchain),
		Context:              strings.TrimSpace(opts.Context),
		SuiteID:              grade.SuiteID,
		SuiteVersion:         grade.SuiteVersion,
		SuiteDigest:          grade.SuiteDigest,
		AnswerKeyCommitment:  grade.AnswerKeyCommitment,
		SubmissionDigest:     grade.SubmissionDigest,
		Score:                grade.Score,
		Denominator:          grade.Denominator,
		IssuedAt:             issuedAt,
		NotBefore:            notBefore,
		ExpiresAt:            expiresAt,
		HighStakesProhibited: true,
		UseNotice:            DefaultUseNotice,
	}

	signingInput, err := credentialSigningBytes(claims)
	if err != nil {
		return Credential{}, GradeResult{}, err
	}
	sig := ed25519.Sign(opts.PrivateKey, signingInput)

	cred := Credential{
		Claims:    claims,
		Algorithm: AlgorithmEd25519,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
	return cred, grade, nil
}

// VerifyCredential independently verifies a signed credential using a caller-
// pinned Ed25519 public key and required expected subject, suite digest, and
// usage context.
func VerifyCredential(cred Credential, opts VerifyOptions) error {
	if len(opts.PinnedPublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: pinned Ed25519 public key is required", ErrInvalidInput)
	}
	if !isNonEmptyText(opts.ExpectedSubject) {
		return fmt.Errorf("%w: expected subject is required", ErrInvalidInput)
	}
	if !isValidSHA256Digest(opts.ExpectedSuiteDigest) {
		return fmt.Errorf("%w: expected suite digest must be a valid sha256 digest", ErrInvalidInput)
	}
	if !isNonEmptyText(opts.ExpectedContext) {
		return fmt.Errorf("%w: expected context is required", ErrInvalidInput)
	}
	if opts.MinScore < 0 {
		return fmt.Errorf("%w: min score cannot be negative", ErrInvalidInput)
	}
	if opts.MinScoreRatio < 0 || opts.MinScoreRatio > 1 {
		return fmt.Errorf("%w: min score ratio must be between 0 and 1", ErrInvalidInput)
	}

	if cred.Algorithm != AlgorithmEd25519 {
		return fmt.Errorf("%w: got %q", ErrUnsupportedAlgorithm, cred.Algorithm)
	}
	sig, err := base64.StdEncoding.DecodeString(cred.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed signature encoding", ErrInvalidSignature)
	}

	signingInput, err := credentialSigningBytes(cred.Claims)
	if err != nil {
		return err
	}
	if !ed25519.Verify(opts.PinnedPublicKey, signingInput, sig) {
		return ErrInvalidSignature
	}

	pinnedKeyID, err := KeyID(opts.PinnedPublicKey)
	if err != nil {
		return err
	}
	claims := cred.Claims

	if claims.IssuerKeyID != pinnedKeyID {
		return fmt.Errorf("%w: claims key ID %q != pinned key ID %q", ErrKeyMismatch, claims.IssuerKeyID, pinnedKeyID)
	}
	if claims.Schema != CredentialSchema {
		return fmt.Errorf("%w: credential schema must be %q", ErrInvalidInput, CredentialSchema)
	}
	if !isNonEmptyText(claims.CredentialID) ||
		!isNonEmptyText(claims.Issuer) ||
		!isNonEmptyText(claims.Subject) ||
		!isNonEmptyText(claims.Model) ||
		!isNonEmptyText(claims.Toolchain) ||
		!isNonEmptyText(claims.Context) ||
		!isValidToken(claims.SuiteID) ||
		!isValidToken(claims.SuiteVersion) ||
		!isValidSHA256Digest(claims.SuiteDigest) ||
		!isValidSHA256Digest(claims.AnswerKeyCommitment) ||
		!isValidSHA256Digest(claims.SubmissionDigest) {
		return fmt.Errorf("%w: credential is missing required bound claims", ErrInvalidInput)
	}

	if !claims.HighStakesProhibited || !isNonEmptyText(claims.UseNotice) {
		return ErrHighStakesProhibited
	}

	if err := checkNoSelfAssessment(claims.Issuer, claims.Subject, pinnedKeyID, claims.SubjectKeyID); err != nil {
		return err
	}
	if opts.SubjectKeyID != "" {
		expectedSubjectKeyID := strings.TrimSpace(opts.SubjectKeyID)
		if expectedSubjectKeyID == "" {
			return fmt.Errorf("%w: subject key ID must not be whitespace-only", ErrInvalidInput)
		}
		if strings.EqualFold(expectedSubjectKeyID, pinnedKeyID) {
			return fmt.Errorf("%w: expected subject key ID equals pinned assessor key ID", ErrSelfAssessment)
		}
		if strings.TrimSpace(claims.SubjectKeyID) == "" {
			return fmt.Errorf("%w: credential omits subject_key_id required by verifier", ErrSubjectMismatch)
		}
		if !strings.EqualFold(claims.SubjectKeyID, expectedSubjectKeyID) {
			return fmt.Errorf("%w: credential subject_key_id %q != expected %q", ErrSubjectMismatch, claims.SubjectKeyID, expectedSubjectKeyID)
		}
	}

	if claims.Denominator <= 0 || claims.Score < 0 || claims.Score > claims.Denominator {
		return fmt.Errorf("%w: score %d / denominator %d", ErrInvalidScore, claims.Score, claims.Denominator)
	}

	maxValidity := opts.MaxValidity
	if maxValidity <= 0 {
		maxValidity = DefaultMaxValidity
	}
	if err := validateTimeRange(claims.IssuedAt.UTC(), claims.NotBefore.UTC(), claims.ExpiresAt.UTC(), maxValidity); err != nil {
		return err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if now.Before(claims.NotBefore.UTC()) {
		return fmt.Errorf("%w: now %s before not_before %s", ErrCredentialNotYetValid, now.Format(time.RFC3339), claims.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(claims.ExpiresAt.UTC()) {
		return fmt.Errorf("%w: now %s at or after expires_at %s", ErrCredentialExpired, now.Format(time.RFC3339), claims.ExpiresAt.UTC().Format(time.RFC3339))
	}

	if claims.Context != strings.TrimSpace(opts.ExpectedContext) {
		return fmt.Errorf("%w: got %q, expected %q", ErrContextMismatch, claims.Context, opts.ExpectedContext)
	}
	if claims.Subject != strings.TrimSpace(opts.ExpectedSubject) {
		return fmt.Errorf("%w: got %q, expected %q", ErrSubjectMismatch, claims.Subject, opts.ExpectedSubject)
	}
	if claims.SuiteDigest != opts.ExpectedSuiteDigest {
		return fmt.Errorf("%w: got %q, expected %q", ErrSuiteMismatch, claims.SuiteDigest, opts.ExpectedSuiteDigest)
	}
	if opts.ExpectedIssuer != "" && claims.Issuer != strings.TrimSpace(opts.ExpectedIssuer) {
		return fmt.Errorf("%w: got %q, expected %q", ErrIssuerMismatch, claims.Issuer, opts.ExpectedIssuer)
	}
	if opts.ExpectedSuiteID != "" && claims.SuiteID != opts.ExpectedSuiteID {
		return fmt.Errorf("%w: suite_id %q != expected %q", ErrSuiteMismatch, claims.SuiteID, opts.ExpectedSuiteID)
	}
	if opts.ExpectedSuiteVersion != "" && claims.SuiteVersion != opts.ExpectedSuiteVersion {
		return fmt.Errorf("%w: suite_version %q != expected %q", ErrSuiteMismatch, claims.SuiteVersion, opts.ExpectedSuiteVersion)
	}
	if opts.ExpectedModel != "" && claims.Model != strings.TrimSpace(opts.ExpectedModel) {
		return fmt.Errorf("%w: got %q, expected %q", ErrModelMismatch, claims.Model, opts.ExpectedModel)
	}
	if opts.ExpectedToolchain != "" && claims.Toolchain != strings.TrimSpace(opts.ExpectedToolchain) {
		return fmt.Errorf("%w: got %q, expected %q", ErrToolchainMismatch, claims.Toolchain, opts.ExpectedToolchain)
	}
	if opts.MinScore > 0 && claims.Score < opts.MinScore {
		return fmt.Errorf("%w: score %d < minimum %d", ErrScoreBelowThreshold, claims.Score, opts.MinScore)
	}
	if opts.MinScoreRatio > 0 && float64(claims.Score)/float64(claims.Denominator) < opts.MinScoreRatio {
		return fmt.Errorf("%w: ratio %.4f < minimum %.4f", ErrScoreBelowThreshold, float64(claims.Score)/float64(claims.Denominator), opts.MinScoreRatio)
	}
	return nil
}

func credentialSigningBytes(claims CredentialClaims) ([]byte, error) {
	canonical := claims
	if !canonical.IssuedAt.IsZero() {
		canonical.IssuedAt = canonical.IssuedAt.UTC()
	}
	if !canonical.NotBefore.IsZero() {
		canonical.NotBefore = canonical.NotBefore.UTC()
	}
	if !canonical.ExpiresAt.IsZero() {
		canonical.ExpiresAt = canonical.ExpiresAt.UTC()
	}
	payload, err := canonicalJSON(canonical)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(domainCredential)+len(payload))
	out = append(out, domainCredential...)
	out = append(out, payload...)
	return out, nil
}

func checkNoSelfAssessment(issuer, subject, issuerKeyID, subjectKeyID string) error {
	if normalizeIdentity(issuer) == normalizeIdentity(subject) {
		return fmt.Errorf("%w: issuer %q cannot assess itself", ErrSelfAssessment, issuer)
	}
	if subjectKeyID != "" && strings.EqualFold(strings.TrimSpace(subjectKeyID), strings.TrimSpace(issuerKeyID)) {
		return fmt.Errorf("%w: subject key ID matches assessor key ID %q", ErrSelfAssessment, issuerKeyID)
	}
	return nil
}

func validateTimeRange(issuedAt, notBefore, expiresAt time.Time, maxValidity time.Duration) error {
	if issuedAt.IsZero() || notBefore.IsZero() || expiresAt.IsZero() {
		return fmt.Errorf("%w: issued_at, not_before, and expires_at are required", ErrInvalidTimeRange)
	}
	if notBefore.Before(issuedAt) {
		return fmt.Errorf("%w: not_before %s precedes issued_at %s", ErrInvalidTimeRange, notBefore.Format(time.RFC3339), issuedAt.Format(time.RFC3339))
	}
	if !expiresAt.After(notBefore) {
		return fmt.Errorf("%w: expires_at %s must be after not_before %s", ErrInvalidTimeRange, expiresAt.Format(time.RFC3339), notBefore.Format(time.RFC3339))
	}
	if maxValidity > 0 && expiresAt.Sub(notBefore) > maxValidity {
		return fmt.Errorf("%w: validity window %s exceeds maximum %s", ErrInvalidTimeRange, expiresAt.Sub(notBefore), maxValidity)
	}
	return nil
}

func randomCredentialID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("probatio: generate credential id: %w", err)
	}
	return "cred-" + hex.EncodeToString(buf[:]), nil
}
