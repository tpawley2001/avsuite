package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ReputationInfo is what a hash lookup told us about a file.
type ReputationInfo struct {
	Malicious bool   `json:"malicious"`
	Signature string `json:"signature,omitempty"`
	FileType  string `json:"file_type,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`
	Source    string `json:"source,omitempty"`
}

// ReputationClient queries abuse.ch's MalwareBazaar for a known-bad hash.
//
// The lookup is opt-in because it discloses the hash of every file scanned to
// a third party. MalwareBazaar now requires a free Auth-Key; without one the
// API returns an error and the engine simply carries on.
type ReputationClient struct {
	url     string
	authKey string
	hc      *http.Client
}

func NewReputationClient(apiURL, authKey string, timeout time.Duration) *ReputationClient {
	if apiURL == "" {
		apiURL = "https://mb-api.abuse.ch/api/v1/"
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &ReputationClient{
		url:     apiURL,
		authKey: authKey,
		hc:      &http.Client{Timeout: timeout},
	}
}

type mbResponse struct {
	QueryStatus string `json:"query_status"`
	Data        []struct {
		SHA256Hash string `json:"sha256_hash"`
		Signature  string `json:"signature"`
		FileType   string `json:"file_type_mime"`
		FirstSeen  string `json:"first_seen"`
	} `json:"data"`
}

// Lookup returns nil (with no error) when the hash is simply not known.
func (c *ReputationClient) Lookup(ctx context.Context, sha256 string) (*ReputationInfo, error) {
	if sha256 == "" {
		return nil, nil
	}
	form := url.Values{"query": {"get_info"}, "hash": {sha256}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.authKey != "" {
		req.Header.Set("Auth-Key", c.authKey)
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("reputation lookup returned HTTP %d", resp.StatusCode)
	}

	var out mbResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	switch out.QueryStatus {
	case "ok":
		if len(out.Data) == 0 {
			return nil, nil
		}
		d := out.Data[0]
		sig := d.Signature
		if sig == "" {
			sig = "known malware"
		}
		return &ReputationInfo{
			Malicious: true,
			Signature: sig,
			FileType:  d.FileType,
			FirstSeen: d.FirstSeen,
			Source:    "MalwareBazaar",
		}, nil
	case "hash_not_found":
		return nil, nil
	default:
		return nil, fmt.Errorf("reputation query: %s", out.QueryStatus)
	}
}
