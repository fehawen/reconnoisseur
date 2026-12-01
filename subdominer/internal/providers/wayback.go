package providers

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fehawen/reconnoisseur/internal/shared/model"
	"github.com/fehawen/reconnoisseur/internal/shared/normalize"
	"github.com/fehawen/reconnoisseur/internal/shared/provider"
	"github.com/fehawen/reconnoisseur/internal/shared/wayback"
)

type WaybackProvider struct {
	provider.Metadata
	BaseURL string
}

func (p *WaybackProvider) Query(
	ctx context.Context,
	domain string,
	client *http.Client,
	_ string,
) ([]model.Result, error) {
	domain, err := normalize.Domain(domain, "")
	if err != nil {
		return nil, &model.ProviderError{
			Reason: "invalid_domain",
			Err:    err,
		}
	}

	captures, queryErr := wayback.Query(ctx, client, p.BaseURL, domain, false)

	observedAt := time.Now().UTC()
	results := make([]model.Result, 0, len(captures))

	for _, capture := range captures {
		timestamp := strings.TrimSpace(capture.Timestamp)
		original := strings.TrimSpace(capture.Original)
		if timestamp == "" || original == "" {
			continue
		}

		capturedAt := provider.ParseTimestamp(timestamp)

		originalURL, err := url.Parse(original)
		if err != nil || originalURL.Hostname() == "" {
			continue
		}

		hostname, wildcard, err := normalize.Hostname(
			domain, originalURL.Hostname(),
		)
		if err != nil {
			continue
		}

		reference := "https://web.archive.org/web/" +
			timestamp + "/" + original

		results = append(results, model.Result{
			URL: hostname,
			Evidence: []model.Evidence{
				{
					Source:     p.Name(),
					ObservedAt: observedAt,
					FirstSeen:  capturedAt,
					RecordType: "archived-url",
					Reference:  reference,
					Wildcard:   wildcard,
				},
			},
		})
	}

	return results, queryErr
}
