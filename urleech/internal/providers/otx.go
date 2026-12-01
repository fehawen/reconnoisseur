package providers

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fehawen/reconnoisseur/internal/shared/model"
	"github.com/fehawen/reconnoisseur/internal/shared/otx"
	"github.com/fehawen/reconnoisseur/internal/shared/provider"
)

type OTXProvider struct {
	provider.Metadata
	BaseURL string
}

func (p *OTXProvider) Query(ctx context.Context, domain string, client *http.Client, apiKey string) ([]model.Result, error) {
	base := otx.DomainEndpoint
	if p.BaseURL != "" {
		base = strings.TrimRight(p.BaseURL, "/") + "/api/v1/indicators/domain/"
	}

	items, queryErr := otx.URLs(ctx, client, base, domain, apiKey)
	observed := time.Now().UTC()
	results := make([]model.Result, 0, len(items))
	for _, item := range items {
		e := model.Evidence{
			Source:     p.Name(),
			ObservedAt: observed,
			SourceTime: provider.ParseTimestamp(item.Date),
			RecordType: "threat-intelligence-url",
			StatusCode: item.HTTPCode,
			Reference:  "https://otx.alienvault.com/indicator/domain/" + url.PathEscape(domain),
		}
		results = append(results, model.Result{Domain: domain, URL: item.URL, Evidence: []model.Evidence{e}})
	}
	return results, queryErr
}
