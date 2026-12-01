package wayback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fehawen/reconnoisseur/internal/shared/httpclient"
	"github.com/fehawen/reconnoisseur/internal/shared/model"
	"github.com/fehawen/reconnoisseur/internal/shared/provider"
)

const (
	defaultEndpoint = "https://web.archive.org/cdx/search/cdx"
	pageSize        = 10000
	maxPages        = 100
	maxAttempts     = 3
	retryDelay      = time.Second
)

type Capture struct {
	Timestamp  string
	Original   string
	StatusCode string
	MIMEType   string
}

func Query(ctx context.Context, client *http.Client, endpoint, domain string, metadata bool) ([]Capture, error) {
	return query(ctx, client, endpoint, domain, metadata, maxPages, retryDelay)
}

func query(ctx context.Context, client *http.Client, endpoint, domain string, metadata bool, pageLimit int, delay time.Duration) ([]Capture, error) {
	if endpoint == "" {
		endpoint = defaultEndpoint
	}

	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, &model.ProviderError{Reason: "invalid_endpoint", Err: err}
	}

	params := u.Query()
	params.Set("url", domain)
	params.Set("matchType", "domain")
	params.Set("output", "json")

	fields := "timestamp,original"

	if metadata {
		fields += ",statuscode,mimetype"
	}

	params.Set("fl", fields)
	params.Set("collapse", "urlkey")
	params.Set("limit", strconv.Itoa(pageSize))
	params.Set("showResumeKey", "true")
	params.Del("resumeKey")

	var captures []Capture
	seen := make(map[string]bool)

	for page := 1; page <= pageLimit; page++ {
		u.RawQuery = params.Encode()
		rows, next, err := fetchPage(ctx, client, u.String(), delay)
		if err != nil {
			return captures, err
		}

		captures = append(captures, rows...)

		if next == "" {
			return captures, nil
		}

		if seen[next] {
			return captures, &model.ProviderError{Reason: "pagination_error", Err: errors.New("repeated CDX resume key")}
		}

		seen[next] = true

		params.Set("resumeKey", next)
	}

	return captures, &model.ProviderError{Reason: "pagination_limit_reached"}
}

func fetchPage(ctx context.Context, client *http.Client, endpoint string, delay time.Duration) ([]Capture, string, error) {
	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, "", &model.ProviderError{Reason: "request_failed", Err: ctx.Err()}
		}

		var body []byte
		body, err = httpclient.Get(ctx, client, endpoint, nil)
		if err == nil {
			var captures []Capture
			var next string

			captures, next, err = decodePage(body)
			if err == nil {
				return captures, next, nil
			}
		}

		if attempt == maxAttempts || !retryable(err) {
			break
		}

		if err := provider.Wait(ctx, delay*time.Duration(attempt)); err != nil {
			return nil, "", &model.ProviderError{Reason: "request_failed", Err: err}
		}
	}

	return nil, "", err
}

func retryable(err error) bool {
	var pe *model.ProviderError
	if !errors.As(err, &pe) {
		return false
	}

	switch pe.Reason {
	case "request_failed", "response_read_failed", "invalid_response", "http_status_429":
		return true
	}

	return strings.HasPrefix(pe.Reason, "http_status_5")
}

func decodePage(body []byte) ([]Capture, string, error) {
	invalid := func(message string) ([]Capture, string, error) {
		return nil, "", &model.ProviderError{Reason: "invalid_response", Err: errors.New(message)}
	}

	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, "", &model.ProviderError{Reason: "invalid_response", Err: err}
	}

	if rows == nil {
		return invalid("expected CDX JSON array")
	}

	if len(rows) == 0 {
		return nil, "", nil
	}

	indices := make(map[string]int)

	for i, field := range rows[0] {
		indices[field] = i
	}

	for _, field := range []string{"timestamp", "original"} {
		if _, ok := indices[field]; !ok {
			return invalid(fmt.Sprintf("missing CDX field %q", field))
		}
	}

	rows = rows[1:]
	var next string

	// CDX returns an empty row followed by a single URL-encoded resume key.
	if n := len(rows); n >= 2 && len(rows[n-2]) == 0 {
		if len(rows[n-1]) != 1 {
			return invalid("malformed CDX resume key")
		}

		var err error

		next, err = url.QueryUnescape(rows[n-1][0])
		if err != nil || strings.TrimSpace(next) == "" {
			return invalid("invalid CDX resume key")
		}

		rows = rows[:n-2]
	}

	captures := make([]Capture, 0, len(rows))

	for _, row := range rows {
		if len(row) == 0 || indices["timestamp"] >= len(row) || indices["original"] >= len(row) {
			return invalid("malformed CDX capture row")
		}

		capture := Capture{Timestamp: row[indices["timestamp"]], Original: row[indices["original"]]}

		if i, ok := indices["statuscode"]; ok && i < len(row) {
			capture.StatusCode = row[i]
		}

		if i, ok := indices["mimetype"]; ok && i < len(row) {
			capture.MIMEType = row[i]
		}

		captures = append(captures, capture)
	}

	return captures, next, nil
}
