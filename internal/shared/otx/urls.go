// Package otx provides shared access to AlienVault OTX URL observations.
package otx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fehawen/reconnoisseur/internal/shared/httpclient"
	"github.com/fehawen/reconnoisseur/internal/shared/model"
	"github.com/fehawen/reconnoisseur/internal/shared/normalize"
	"github.com/fehawen/reconnoisseur/internal/shared/provider"
)

const DomainEndpoint = "https://otx.alienvault.com/api/v1/indicators/domain/"
const maxPages = 20
const pageDelay = 250 * time.Millisecond

type URLRecord struct {
	URL      string `json:"url"`
	Date     string `json:"date"`
	HTTPCode int    `json:"httpcode"`
}

type response struct {
	URLList []URLRecord `json:"url_list"`
	HasNext bool        `json:"has_next"`
}

// URLs retrieves scoped, normalized HTTP(S) URL observations. On failure it
// returns records from complete pages along with the error.
func URLs(ctx context.Context, client *http.Client, base, domain, apiKey string) ([]URLRecord, error) {
	return urls(ctx, client, base, domain, apiKey, maxPages, pageDelay)
}

func urls(ctx context.Context, client *http.Client, base, domain, apiKey string, pageLimit int, delay time.Duration) ([]URLRecord, error) {
	if base == "" {
		base = DomainEndpoint
	}
	endpoint, err := url.Parse(strings.TrimRight(base, "/") + "/" + url.PathEscape(domain) + "/url_list")
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") {
		return nil, &model.ProviderError{Reason: "invalid_endpoint", Err: err}
	}

	headers := make(http.Header)
	if key := strings.TrimSpace(apiKey); key != "" {
		headers.Set("X-OTX-API-KEY", key)
	}

	var records []URLRecord
	seenRecords := make(map[URLRecord]bool)
	seenPages := make(map[[sha256.Size]byte]bool)
	params := endpoint.Query()
	for page := 1; page <= pageLimit; page++ {
		if page > 1 {
			if err := provider.Wait(ctx, delay); err != nil {
				return records, &model.ProviderError{Reason: "request_failed", Err: err}
			}
		}
		params.Set("page", strconv.Itoa(page))
		endpoint.RawQuery = params.Encode()
		body, err := httpclient.Get(ctx, client, endpoint.String(), headers)
		if err != nil {
			return records, err
		}

		var data response
		if err := json.Unmarshal(body, &data); err != nil {
			return records, &model.ProviderError{Reason: "invalid_response", Err: err}
		}
		if data.URLList == nil {
			return records, &model.ProviderError{Reason: "invalid_response", Err: errors.New("missing OTX url_list")}
		}
		if data.HasNext && len(data.URLList) == 0 {
			return records, &model.ProviderError{Reason: "pagination_error", Err: errors.New("pagination continued with an empty page")}
		}
		// Use the decoded records rather than raw JSON to ignore formatting changes.
		encoded, err := json.Marshal(data.URLList)
		if err != nil {
			return records, &model.ProviderError{Reason: "invalid_response", Err: err}
		}
		pageKey := sha256.Sum256(encoded)
		if seenPages[pageKey] && data.HasNext {
			return records, &model.ProviderError{Reason: "pagination_error", Err: errors.New("repeated OTX page")}
		}
		seenPages[pageKey] = true

		for _, item := range data.URLList {
			normalized, err := normalize.URL(item.URL, domain)
			if err != nil {
				continue
			}
			item.URL = normalized
			if seenRecords[item] {
				continue
			}
			seenRecords[item] = true
			records = append(records, item)
		}
		if !data.HasNext {
			return records, nil
		}
	}
	return records, &model.ProviderError{Reason: "result_limit_reached"}
}
