package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
)

const maxInputLine = 64 << 20

type Config struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

type Rule struct {
	Host     string
	Wildcard bool
	Labels   int
}

type Filter struct {
	include           []Rule
	exclude           []Rule
	excludeSubstrings []string
}

func Run(args []string, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("scoperate", flag.ContinueOnError)

	flags.SetOutput(io.Discard)

	configPath := flags.String("config", "", "JSON scope configuration file")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if *configPath == "" {
		return errors.New("-config is required")
	}

	if flags.NArg() != 0 {
		return errors.New("positional arguments are not supported; input must come from stdin")
	}

	configFile, err := os.Open(*configPath)
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}

	defer configFile.Close()

	filter, err := LoadFilter(configFile)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64*1024), maxInputLine)
	writer := bufio.NewWriter(output)

	defer writer.Flush()

	line := 0
	for scanner.Scan() {
		line++
		record := scanner.Bytes()
		var fields map[string]json.RawMessage

		if err := json.Unmarshal(record, &fields); err != nil {
			return fmt.Errorf("stdin line %d: invalid JSON: %w", line, err)
		}

		if fields == nil {
			return fmt.Errorf("stdin line %d: expected a JSON object", line)
		}

		rawURL, ok := fields["url"]
		if !ok {
			return fmt.Errorf("stdin line %d: missing url field", line)
		}

		var value string
		if err := json.Unmarshal(rawURL, &value); err != nil || strings.TrimSpace(value) == "" {
			return fmt.Errorf("stdin line %d: url must be a non-empty string", line)
		}

		host, path, err := hostAndPathFromURL(value)
		if err != nil {
			return fmt.Errorf("stdin line %d: invalid url %q: %w", line, value, err)
		}

		if filter.allows(host, path) {
			if _, err := writer.Write(record); err != nil {
				return fmt.Errorf("write output: %w", err)
			}

			if err := writer.WriteByte('\n'); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}

	if err := writer.Flush(); err != nil {
		return fmt.Errorf("write output: %w", err)
	}

	return nil
}

func LoadFilter(r io.Reader) (*Filter, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	var raw map[string]json.RawMessage

	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}

	if raw == nil {
		return nil, errors.New("configuration must be a JSON object")
	}

	for _, key := range []string{"include", "exclude"} {
		value, ok := raw[key]

		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, fmt.Errorf("%q must be present and must be an array", key)
		}
	}

	var config Config

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&config); err != nil {
		return nil, err
	}

	if config.Include == nil || config.Exclude == nil {
		return nil, errors.New("include and exclude must both be arrays (empty arrays are allowed)")
	}

	filter := &Filter{}

	for _, pattern := range config.Include {
		rule, err := parseRule(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid include pattern %q: %w", pattern, err)
		}

		filter.include = append(filter.include, rule)
	}

	for _, pattern := range config.Exclude {
		trimmed := strings.TrimSpace(pattern)
		if len(trimmed) >= 2 && strings.HasPrefix(trimmed, "*") && strings.HasSuffix(trimmed, "*") {
			fragment := trimmed[1 : len(trimmed)-1]
			if fragment == "" || strings.ContainsAny(fragment, "*?#") || strings.Contains(fragment, "://") {
				return nil, fmt.Errorf("invalid exclude pattern %q: expected a non-empty hostname or path fragment between two asterisks", pattern)
			}
			filter.excludeSubstrings = append(filter.excludeSubstrings, fragment)
			continue
		}

		rule, err := parseRule(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude pattern %q: %w", pattern, err)
		}

		filter.exclude = append(filter.exclude, rule)
	}

	return filter, nil
}

func parseRule(pattern string) (Rule, error) {
	pattern = strings.TrimSpace(pattern)

	if pattern == "" {
		return Rule{}, errors.New("pattern is empty")
	}

	rule := Rule{}

	if strings.HasPrefix(pattern, "*.") {
		rule.Wildcard = true
		pattern = strings.TrimPrefix(pattern, "*.")
	} else if strings.Contains(pattern, "*") {
		return Rule{}, errors.New("wildcard is only supported as a leading '*.'")
	}

	if strings.ContainsAny(pattern, "/:@?#[]") {
		return Rule{}, errors.New("pattern must be a hostname without scheme, port, path, or credentials")
	}

	host, err := normalizeHost(pattern)
	if err != nil {
		return Rule{}, err
	}

	if rule.Wildcard && net.ParseIP(host) != nil {
		return Rule{}, errors.New("wildcard patterns cannot target IP addresses")
	}

	rule.Host = host
	rule.Labels = strings.Count(host, ".") + 1

	return rule, nil
}

func normalizeHost(host string) (string, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")

	if host == "" {
		return "", errors.New("hostname is empty")
	}

	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}

	if len(host) > 253 {
		return "", errors.New("hostname exceeds 253 characters")
	}

	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid DNS hostname %q", host)
		}

		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("invalid DNS hostname %q", host)
			}
		}
	}

	return host, nil
}

func hostAndPathFromURL(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("value is empty")
	}

	host := raw
	path := ""
	if strings.Contains(raw, "://") {
		parsed, err := url.Parse(raw)
		if err != nil {
			return "", "", err
		}

		if parsed.Scheme == "" || parsed.Hostname() == "" {
			return "", "", errors.New("URL must be absolute and include a hostname")
		}

		host = parsed.Hostname()
		path = parsed.Path
	} else if strings.ContainsAny(raw, "/?#@") {
		return "", "", errors.New("expected an absolute URL or a bare hostname")
	}

	wildcard := strings.HasPrefix(host, "*.")
	if wildcard {
		host = strings.TrimPrefix(host, "*.")
	} else if strings.Contains(host, "*") {
		return "", "", errors.New("wildcard is only supported as a leading '*.'")
	}

	host, err := normalizeHost(host)
	if err != nil {
		return "", "", err
	}

	if wildcard {
		if net.ParseIP(host) != nil {
			return "", "", errors.New("wildcard hostnames cannot target IP addresses")
		}

		host = "*." + host
	}

	return host, path, nil
}

func (f *Filter) Allows(host string) bool {
	return f.allows(host, "")
}

func (f *Filter) allows(host, path string) bool {
	wildcard := strings.HasPrefix(host, "*.")
	if wildcard {
		host = strings.TrimPrefix(host, "*.")
	} else if strings.Contains(host, "*") {
		return false
	}

	host, err := normalizeHost(host)
	if err != nil {
		return false
	}

	for _, fragment := range f.excludeSubstrings {
		if strings.Contains(host, strings.ToLower(fragment)) || strings.Contains(path, fragment) {
			return false
		}
	}

	bestSpecificity := -1
	bestIncluded := false
	bestExcluded := false

	consider := func(rule Rule, included bool) {
		matches := rule.matches(host)
		if wildcard {
			matches = rule.Wildcard && (host == rule.Host || strings.HasSuffix(host, "."+rule.Host))
		}
		if !matches {
			return
		}

		specificity := rule.Labels * 2

		if !rule.Wildcard {
			specificity++
		}

		if specificity > bestSpecificity {
			bestSpecificity = specificity
			bestIncluded = included
			bestExcluded = !included
		} else if specificity == bestSpecificity && !included {
			bestExcluded = true // Exclusion wins a tie.
		}
	}

	for _, rule := range f.include {
		consider(rule, true)
	}

	for _, rule := range f.exclude {
		consider(rule, false)
	}

	return bestSpecificity >= 0 && bestIncluded && !bestExcluded
}

func (r Rule) matches(host string) bool {
	if !r.Wildcard {
		return host == r.Host
	}

	return host != r.Host && strings.HasSuffix(host, "."+r.Host)
}
