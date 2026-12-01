package providers

import (
	"context"
	"net/http"
	"strconv"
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

func (p *WaybackProvider) Query(ctx context.Context, domain string, client *http.Client, _ string) ([]model.Result, error) {
	captures, queryErr := wayback.Query(ctx, client, p.BaseURL, domain, true)

	observed := time.Now().UTC()
	results := make([]model.Result, 0, len(captures))
	for _, capture := range captures {
		rawURL := strings.TrimSpace(capture.Original)

		normalized, err := normalize.URL(rawURL, domain)
		if err != nil {
			continue
		}

		e := model.Evidence{
			Source:     p.Name(),
			ObservedAt: observed,
			SourceTime: provider.ParseTimestamp(capture.Timestamp),
			RecordType: "archive-capture",
		}

		e.StatusCode, _ = strconv.Atoi(capture.StatusCode)
		e.ContentType = capture.MIMEType

		ts := capture.Timestamp
		if ts != "" {
			e.Reference = "https://web.archive.org/web/" + ts + "/" + rawURL
		}

		results = append(results, model.Result{Domain: domain, URL: normalized, Evidence: []model.Evidence{e}})
	}

	return results, queryErr
}
