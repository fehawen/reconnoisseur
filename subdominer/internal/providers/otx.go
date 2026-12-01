package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fehawen/reconnoisseur/internal/shared/httpclient"
	"github.com/fehawen/reconnoisseur/internal/shared/model"
	"github.com/fehawen/reconnoisseur/internal/shared/normalize"
	"github.com/fehawen/reconnoisseur/internal/shared/otx"
	"github.com/fehawen/reconnoisseur/internal/shared/provider"
)

type OTXProvider struct {
	provider.Metadata
	BaseURL string
}

func (p *OTXProvider) Query(
	ctx context.Context,
	domain string,
	client *http.Client,
	apiKey string,
) ([]model.Result, error) {
	domain, err := normalize.Domain(domain, "")
	if err != nil {
		return nil, &model.ProviderError{
			Reason: "invalid_domain",
			Err:    err,
		}
	}

	base := p.BaseURL
	if base == "" {
		base = otx.DomainEndpoint
	}

	observedAt := time.Now().UTC()
	results, dnsErr := p.passiveDNS(ctx, domain, client, apiKey, base, observedAt)
	items, urlErr := otx.URLs(ctx, client, base, domain, apiKey)
	for _, item := range items {
		u, err := url.Parse(item.URL)
		if err != nil {
			continue
		}
		hostname, wildcard, err := normalize.Hostname(domain, u.Hostname())
		if err != nil {
			continue
		}
		results = append(results, model.Result{
			URL: hostname,
			Evidence: []model.Evidence{{
				Source:     p.Name(),
				ObservedAt: observedAt,
				SourceTime: provider.ParseTimestamp(item.Date),
				RecordType: "threat-intelligence-url",
				Reference:  item.URL,
				StatusCode: item.HTTPCode,
				Wildcard:   wildcard,
			}},
		})
	}

	if dnsErr != nil && urlErr != nil {
		return results, &model.ProviderError{
			Reason: "otx_both_endpoints_incomplete",
			Err:    errors.Join(endpointError("passive_dns", dnsErr), endpointError("url_list", urlErr)),
		}
	}
	return results, errors.Join(endpointError("passive_dns", dnsErr), endpointError("url_list", urlErr))
}

func endpointError(endpoint string, err error) error {
	if err == nil {
		return nil
	}
	var pe *model.ProviderError
	reason := "provider_error"
	if errors.As(err, &pe) && pe.Reason != "" {
		reason = pe.Reason
	}
	return &model.ProviderError{
		Reason: "otx_" + endpoint + "_" + reason,
		Err:    fmt.Errorf("%s: %w", endpoint, err),
	}
}

func (p *OTXProvider) passiveDNS(ctx context.Context, domain string, client *http.Client, apiKey, base string, observedAt time.Time) ([]model.Result, error) {
	endpointURL, err := url.Parse(strings.TrimRight(base, "/") + "/" + url.PathEscape(domain) + "/passive_dns")
	if err != nil || endpointURL.Host == "" || (endpointURL.Scheme != "http" && endpointURL.Scheme != "https") {
		return nil, &model.ProviderError{
			Reason: "invalid_endpoint",
			Err:    err,
		}
	}

	headers := make(http.Header)
	if apiKey != "" {
		headers.Set("X-OTX-API-KEY", apiKey)
	}

	body, err := httpclient.Get(
		ctx,
		client,
		endpointURL.String(),
		headers,
	)
	if err != nil {
		return nil, err
	}

	var response struct {
		PassiveDNS []struct {
			Hostname   string `json:"hostname"`
			RecordType string `json:"record_type"`
			First      string `json:"first"`
			Last       string `json:"last"`
		} `json:"passive_dns"`
	}

	if err := json.Unmarshal(body, &response); err != nil {
		return nil, &model.ProviderError{
			Reason: "invalid_json",
			Err:    err,
		}
	}

	results := make([]model.Result, 0, len(response.PassiveDNS))

	for _, record := range response.PassiveDNS {
		hostname, wildcard, err := normalize.Hostname(domain, record.Hostname)
		if err != nil {
			continue
		}

		firstSeen := provider.ParseTimestamp(record.First)
		lastSeen := provider.ParseTimestamp(record.Last)

		results = append(results, model.Result{
			URL: hostname,
			Evidence: []model.Evidence{
				{
					Source:     p.Name(),
					ObservedAt: observedAt,
					FirstSeen:  firstSeen,
					LastSeen:   lastSeen,
					RecordType: strings.TrimSpace(record.RecordType),
					Reference:  endpointURL.String(),
					Wildcard:   wildcard,
				},
			},
		})
	}

	return results, nil
}
