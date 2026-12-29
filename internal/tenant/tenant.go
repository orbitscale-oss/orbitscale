// Package tenant owns workspaces (orgs), scopes, and tenant asset mapping for
// Orbitscale. Authentication is API-key only.
package tenant

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/proof"
	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

var (
	ErrNotFound       = errors.New("not found")
	ErrForbidden      = errors.New("forbidden")
	ErrConflict       = errors.New("conflict")
	ErrInvalid        = errors.New("invalid input")
	ErrDuplicateScope = errors.New("scope already exists")
)

// Org is a workspace.
type Org struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Slug      string         `json:"slug"`
	Settings  map[string]any `json:"settings,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// Scope kinds.
const (
	ScopeDomain       = "domain"
	ScopeCIDR         = "cidr"
	ScopeASN          = "asn"
	ScopeCloudAccount = "cloud_account"
)

// Verification methods.
const (
	VerifyAuto         = "auto"
	VerifyDNS          = "dns"
	VerifyHTTP         = "http"
	VerifyManual       = "manual"
	VerifySelfAsserted = "self_asserted"
)

// Scope statuses.
const (
	StatusPending  = "pending"
	StatusVerified = "verified"
	StatusFailed   = "failed"
	StatusExpired  = "expired"
)

// Scope is a workspace-owned authorized target boundary.
type Scope struct {
	ID                     string              `json:"id"`
	OrgID                  string              `json:"org_id"`
	Kind                   string              `json:"kind"`
	Value                  string              `json:"value"`
	Label                  string              `json:"label,omitempty"`
	Challenge              string              `json:"challenge,omitempty"`
	Status                 string              `json:"status"`
	VerificationMethod     string              `json:"verification_method,omitempty"`
	LastVerificationStatus string              `json:"last_verification_status,omitempty"`
	LastError              string              `json:"last_error,omitempty"`
	VerifiedAt             *time.Time          `json:"verified_at,omitempty"`
	ExpiresAt              *time.Time          `json:"expires_at,omitempty"`
	LastCheckedAt          *time.Time          `json:"last_checked_at,omitempty"`
	Profile                string              `json:"profile,omitempty"`
	Metadata               map[string]any      `json:"metadata,omitempty"`
	CreatedAt              time.Time           `json:"created_at"`
	UpdatedAt              time.Time           `json:"updated_at"`
	Proof                  *proof.Instructions `json:"proof_instructions,omitempty"`
}

// Verification is one proof attempt.
type Verification struct {
	ID        int64          `json:"id"`
	ScopeID   string         `json:"scope_id"`
	Method    string         `json:"method"`
	Status    string         `json:"status"`
	Challenge string         `json:"challenge,omitempty"`
	Observed  string         `json:"observed,omitempty"`
	Error     string         `json:"error,omitempty"`
	Evidence  map[string]any `json:"evidence,omitempty"`
	CheckedAt time.Time      `json:"checked_at"`
	ExpiresAt *time.Time     `json:"expires_at,omitempty"`
}

// DomainVerifier is the proof engine used by the service.
type DomainVerifier interface {
	Verify(ctx context.Context, domain, challenge, method string) (proof.Result, error)
}

// Options is the tenant runtime configuration.
type Options struct {
	PublicURL string
	ProofTTL  time.Duration
	Now       func() time.Time
}

// OptionsFromConfig adapts process configuration.
func OptionsFromConfig(cfg config.Config) Options {
	opts := Options{
		PublicURL: strings.TrimRight(cfg.PublicURL, "/"),
		ProofTTL:  cfg.ProofTTL,
	}
	if opts.PublicURL == "" {
		opts.PublicURL = "http://127.0.0.1:8080"
	}
	if opts.ProofTTL <= 0 {
		opts.ProofTTL = 90 * 24 * time.Hour
	}
	return opts
}

// Service owns tenant operations.
type Service struct {
	st       *store.Store
	log      *slog.Logger
	opts     Options
	verifier DomainVerifier
}

// New builds a tenant service.
func New(st *store.Store, cfg config.Config, log *slog.Logger) *Service {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{
		st:   st,
		log:  log,
		opts: OptionsFromConfig(cfg),
		verifier: proof.New(proof.Options{
			HTTPClient: safehttp.New(safehttp.Options{
				Timeout:      10 * time.Second,
				AllowPrivate: cfg.AllowPrivateOutbound,
			}),
		}),
	}
}

// SetVerifier replaces the proof engine.
func (s *Service) SetVerifier(v DomainVerifier) {
	if v != nil {
		s.verifier = v
	}
}

// Options returns a copy of the tenant options.
func (s *Service) Options() Options { return s.opts }

// Store exposes the underlying store.
func (s *Service) Store() *store.Store { return s.st }

// Now returns the service clock.
func (s *Service) Now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now().UTC()
	}
	return time.Now().UTC()
}

func newToken(bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[:n]
}
