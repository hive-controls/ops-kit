package cockpit

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// MetaCacheFilename is the daemon's cache of the Cockpit handshake under <data-dir>.
const MetaCacheFilename = "cockpit-meta.json"

// ErrLegacyServer is returned by GetMeta when the server answers 404 to GET
// /v1/meta: a legacy Cockpit that predates the handshake. It is an expected
// outcome, not a failure.
var ErrLegacyServer = errors.New("cockpit server has no /v1/meta (legacy, unversioned)")

// GetMeta fetches GET /v1/meta from the API base URL. It sends the read
// credential (configured for that host) when one resolves; the machine
// credential only when the Ingest base URL is the same origin as the API base
// URL; otherwise none. The unauthenticated form carries only contract_version
// and mode. A 404 returns ErrLegacyServer. The caller bounds the call with ctx.
func (c *Client) GetMeta(ctx context.Context) (cockpitapi.Meta, error) {
	var meta cockpitapi.Meta
	err := c.doJSONAuth(ctx, "read", c.optionalToken(ctx), c.cfg.APIURL, http.MethodGet, cockpitapi.RouteMeta, nil, &meta)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return cockpitapi.Meta{}, ErrLegacyServer
		}
		return cockpitapi.Meta{}, err
	}
	if strings.TrimSpace(meta.ContractVersion) == "" {
		return cockpitapi.Meta{}, errors.New("cockpit meta response has no contract_version")
	}
	return meta, nil
}

// optionalToken resolves the read credential, then the machine credential only
// when it is configured for the same origin as the API base URL, then none. A
// credential is never sent to a host it was not configured for, and a missing
// credential is not an error: the handshake works unauthenticated.
func (c *Client) optionalToken(ctx context.Context) func(force bool) (string, error) {
	machineOK := sameOrigin(c.cfg.APIURL, c.cfg.IngestURL)
	return func(force bool) (string, error) {
		if tok, err := c.getToken(ctx, false, force); err == nil && tok != "" {
			return tok, nil
		}
		if machineOK {
			if tok, err := c.getToken(ctx, true, force); err == nil && tok != "" {
				return tok, nil
			}
		}
		return "", nil
	}
}

func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

// Handshake status values.
const (
	// HandshakeUnknown: no usable cache for this server.
	HandshakeUnknown = "unknown"
	// HandshakeCompatible: the server's contract MAJOR equals the kit's.
	HandshakeCompatible = "compatible"
	// HandshakeIncompatible: the MAJORs differ, or the server's version is unreadable.
	HandshakeIncompatible = "incompatible"
	// HandshakeLegacy: the server answered 404 to GET /v1/meta.
	HandshakeLegacy = "legacy"
)

// Handshake is the evaluated handshake with one Cockpit server.
type Handshake struct {
	Status    string
	Meta      cockpitapi.Meta // zero for HandshakeUnknown and HandshakeLegacy
	FetchedAt time.Time
}

// FullForm reports whether the cached meta is the full form (the server sent a
// server_version), the only form whose capability list is authoritative. The
// short form, and a legacy server, say nothing about capabilities.
func (h Handshake) FullForm() bool {
	return h.Status == HandshakeCompatible && strings.TrimSpace(h.Meta.ServerVersion) != ""
}

// Capable reports whether the server advertised capability cap. It is false for
// the unauthenticated meta form, which carries no capabilities, and for any
// status other than HandshakeCompatible.
func (h Handshake) Capable(capability string) bool {
	if h.Status != HandshakeCompatible {
		return false
	}
	for _, have := range h.Meta.Capabilities {
		if have == capability {
			return true
		}
	}
	return false
}

// EvaluateMeta classifies a fetched meta against the kit's contract MAJOR.
func EvaluateMeta(meta cockpitapi.Meta, fetchedAt time.Time) Handshake {
	h := Handshake{Meta: meta, FetchedAt: fetchedAt, Status: HandshakeIncompatible}
	server, sok := contractMajor(meta.ContractVersion)
	kit, kok := contractMajor(cockpitapi.ContractVersion)
	if sok && kok && server == kit {
		h.Status = HandshakeCompatible
	}
	return h
}

// FetchHandshake asks the server for its meta, evaluates it, and records the
// outcome in the handshake cache: the one fetch-and-cache both the daemon's node
// pusher and a `daemon run -once` prelude use. A legacy server (404) is a
// result, not an error. A failure to fetch returns the error with a zero
// Handshake and writes nothing; a failure to write the cache is returned
// separately and the evaluated Handshake is still valid.
func FetchHandshake(ctx context.Context, c *Client, dataDir string, now time.Time) (hs Handshake, cacheErr, err error) {
	fetched := now.UTC()
	meta, err := c.GetMeta(ctx)
	switch {
	case err == nil:
		hs = EvaluateMeta(meta, fetched)
		cacheErr = WriteMetaCache(dataDir, c.Config().APIURL, &meta, fetched)
	case errors.Is(err, ErrLegacyServer):
		hs = Handshake{Status: HandshakeLegacy, FetchedAt: fetched}
		cacheErr = WriteMetaCache(dataDir, c.Config().APIURL, nil, fetched)
	default:
		return Handshake{}, nil, err
	}
	return hs, cacheErr, nil
}

func contractMajor(version string) (int, bool) {
	major, _, _ := strings.Cut(strings.TrimSpace(version), ".")
	n, err := strconv.Atoi(major)
	return n, err == nil && n >= 0
}

type metaCacheFile struct {
	Version   int              `json:"version"`
	ServerURL string           `json:"server_url"`
	FetchedAt string           `json:"fetched_at"`
	Legacy    bool             `json:"legacy,omitempty"`
	Meta      *cockpitapi.Meta `json:"meta,omitempty"`
}

// WriteMetaCache records a handshake outcome in <dataDir>/cockpit-meta.json
// (0600, atomic). A nil meta records a legacy server.
func WriteMetaCache(dataDir, serverURL string, meta *cockpitapi.Meta, fetchedAt time.Time) error {
	return writeStateFile(dataDir, MetaCacheFilename, metaCacheFile{
		Version:   stateFileVersion,
		ServerURL: normalizeBaseURL(serverURL),
		FetchedAt: fetchedAt.UTC().Format(time.RFC3339),
		Legacy:    meta == nil,
		Meta:      meta,
	})
}

// ReadMetaCache is the one reader of <dataDir>/cockpit-meta.json. It never
// touches the network. A missing, unreadable, corrupt or symlinked file, or one
// recorded for a different server URL, is HandshakeUnknown.
func ReadMetaCache(dataDir, serverURL string) Handshake {
	var f metaCacheFile
	if !readStateFile(dataDir, MetaCacheFilename, &f) {
		return Handshake{Status: HandshakeUnknown}
	}
	if f.ServerURL == "" || f.ServerURL != normalizeBaseURL(serverURL) {
		return Handshake{Status: HandshakeUnknown}
	}
	fetchedAt, err := time.Parse(time.RFC3339, f.FetchedAt)
	if err != nil {
		return Handshake{Status: HandshakeUnknown}
	}
	if f.Legacy {
		return Handshake{Status: HandshakeLegacy, FetchedAt: fetchedAt}
	}
	if f.Meta == nil || strings.TrimSpace(f.Meta.ContractVersion) == "" {
		return Handshake{Status: HandshakeUnknown}
	}
	return EvaluateMeta(*f.Meta, fetchedAt)
}
