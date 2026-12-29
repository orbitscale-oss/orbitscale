package tenant

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OrgAsset maps a shared host observation into one tenant. Criticality and
// owner are tenant-local; the host row itself is never duplicated per org.
type OrgAsset struct {
	OrgID       string         `json:"org_id"`
	HostID      string         `json:"host_id"`
	ScopeID     string         `json:"scope_id,omitempty"`
	IP          string         `json:"ip"`
	Hostnames   []string       `json:"hostnames,omitempty"`
	Domains     []string       `json:"domains,omitempty"`
	Country     string         `json:"country,omitempty"`
	ASN         int64          `json:"asn,omitempty"`
	ASName      string         `json:"as_name,omitempty"`
	OrgName     string         `json:"org,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	Criticality string         `json:"criticality,omitempty"`
	Owner       string         `json:"owner,omitempty"`
	Attributes  map[string]any `json:"attrs,omitempty"`
	OpenPorts   []int32        `json:"open_ports,omitempty"`
	FirstSeen   time.Time      `json:"first_seen"`
	LastSeen    time.Time      `json:"last_seen"`
}

const orgAssetSelect = `
	SELECT a.org_id, a.host_id, coalesce(a.scope_id::text,''), h.ip::text, h.hostnames, h.domains,
	       h.country, h.asn, h.as_name, h.org, h.tags, a.criticality, a.owner, a.attrs, a.first_seen, a.last_seen,
	       coalesce((SELECT array_agg(s.port ORDER BY s.port) FROM services s
	                 WHERE s.host_id=h.id AND s.state='open'), '{}'::integer[]) AS open_ports
	FROM org_assets a JOIN hosts h ON h.id=a.host_id`

// ListOrgAssets returns tenant-mapped hosts. This is the isolation boundary for
// asset inventory: a host absent from org_assets is invisible to the org.
func (s *Service) ListOrgAssets(ctx context.Context, orgID, scopeID string, limit int) ([]OrgAsset, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.st.Pool.Query(ctx, orgAssetSelect+`
		WHERE a.org_id=$1 AND ($2='' OR a.scope_id::text=$2)
		ORDER BY a.last_seen DESC, h.ip LIMIT $3`, orgID, scopeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OrgAsset, 0)
	for rows.Next() {
		var a OrgAsset
		if err := rows.Scan(&a.OrgID, &a.HostID, &a.ScopeID, &a.IP, &a.Hostnames, &a.Domains,
			&a.Country, &a.ASN, &a.ASName, &a.OrgName, &a.Tags, &a.Criticality, &a.Owner,
			&a.Attributes, &a.FirstSeen, &a.LastSeen, &a.OpenPorts); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetOrgAssetByIP loads one tenant asset by IP, returning ErrNotFound when the
// host is not mapped into the org.
func (s *Service) GetOrgAssetByIP(ctx context.Context, orgID, ip string) (*OrgAsset, error) {
	var a OrgAsset
	err := s.st.Pool.QueryRow(ctx, orgAssetSelect+` WHERE a.org_id=$1 AND h.ip=$2::inet`, orgID, ip).Scan(
		&a.OrgID, &a.HostID, &a.ScopeID, &a.IP, &a.Hostnames, &a.Domains,
		&a.Country, &a.ASN, &a.ASName, &a.OrgName, &a.Tags, &a.Criticality, &a.Owner,
		&a.Attributes, &a.FirstSeen, &a.LastSeen, &a.OpenPorts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// LinkOrgAssetByIP maps an existing host into an org. It never invents a host
// observation; discovery must create the host first.
func (s *Service) LinkOrgAssetByIP(ctx context.Context, orgID, scopeID, ip, criticality, owner string) (*OrgAsset, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil, ErrInvalid
	}
	if scopeID != "" {
		if _, err := s.GetScopeForOrg(ctx, orgID, scopeID); err != nil {
			return nil, err
		}
	}
	var hostID string
	err := s.st.Pool.QueryRow(ctx, `SELECT id FROM hosts WHERE ip=$1::inet`, ip).Scan(&hostID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_, err = s.st.Pool.Exec(ctx, `
		INSERT INTO org_assets (org_id, host_id, scope_id, criticality, owner)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (org_id, host_id) DO UPDATE
		SET scope_id=COALESCE(EXCLUDED.scope_id, org_assets.scope_id),
		    criticality=EXCLUDED.criticality,
		    owner=EXCLUDED.owner,
		    last_seen=now()`,
		orgID, hostID, nullString(scopeID), criticality, owner)
	if err != nil {
		return nil, err
	}
	return s.GetOrgAssetByIP(ctx, orgID, ip)
}

// SyncScopeAssets links already-observed hosts that fall inside a verified
// scope. Domain scopes match the apex and its subdomains; CIDR and ASN scopes
// match the corresponding host columns. Cloud-account mapping is connector
// specific and is left to that connector.
//
// It returns the number of rows inserted or refreshed.
func (s *Service) SyncScopeAssets(ctx context.Context, scope *Scope) (int64, error) {
	if scope == nil || scope.OrgID == "" || scope.ID == "" {
		return 0, ErrInvalid
	}
	var tag interface{ RowsAffected() int64 }
	var err error
	switch scope.Kind {
	case ScopeDomain:
		tag, err = s.st.Pool.Exec(ctx, `
			INSERT INTO org_assets (org_id, host_id, scope_id, first_seen, last_seen)
			SELECT $1, h.id, $2, now(), now()
			FROM hosts h
			WHERE EXISTS (
				SELECT 1 FROM unnest(coalesce(h.domains, '{}'::text[]) || coalesce(h.hostnames, '{}'::text[])) AS d
				WHERE lower(d) = lower($3) OR lower(d) LIKE '%.' || lower($3)
			)
			ON CONFLICT (org_id, host_id) DO UPDATE
			SET last_seen=now(), scope_id=COALESCE(org_assets.scope_id, EXCLUDED.scope_id)`,
			scope.OrgID, scope.ID, scope.Value)
	case ScopeCIDR:
		tag, err = s.st.Pool.Exec(ctx, `
			INSERT INTO org_assets (org_id, host_id, scope_id, first_seen, last_seen)
			SELECT $1, h.id, $2, now(), now() FROM hosts h WHERE h.ip <<= $3::cidr
			ON CONFLICT (org_id, host_id) DO UPDATE
			SET last_seen=now(), scope_id=COALESCE(org_assets.scope_id, EXCLUDED.scope_id)`,
			scope.OrgID, scope.ID, scope.Value)
	case ScopeASN:
		tag, err = s.st.Pool.Exec(ctx, `
			INSERT INTO org_assets (org_id, host_id, scope_id, first_seen, last_seen)
			SELECT $1, h.id, $2, now(), now() FROM hosts h WHERE h.asn = $3::bigint
			ON CONFLICT (org_id, host_id) DO UPDATE
			SET last_seen=now(), scope_id=COALESCE(org_assets.scope_id, EXCLUDED.scope_id)`,
			scope.OrgID, scope.ID, scope.Value)
	default:
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
