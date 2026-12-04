package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunWithSubstringExcludes(t *testing.T) {
	config := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(config, []byte(`{
  "include": ["*.example.org", "x.foo.example.org", "*.test.example.org"],
  "exclude": ["*.foo.*", "*needle*", "*foo-bar.*", "*.foo-bar*", "*.foo-bar.baz.*", "*/private/*", "*.example.org"]
 }`), 0600); err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		`{"url":"x.FOO.example.org"}`,
		`{"url":"https://a.test.example.org/p/needle/s"}`,
		`{"url":"https://a.test.example.org/foo%2Dbar.txt"}`,
		`{"url":"https://a.test.example.org/x.foo-bar"}`,
		`{"url":"https://a.test.example.org/x.foo-bar.baz.txt"}`,
		`{"url":"https://a.test.example.org/private/page"}`,
		`{"url":"https://a.test.example.org/NEEDLE?q=needle#needle","keep":true}`,
		`{"url":"other.example.org"}`,
		`{"url":"a.test.example.org"}`,
	}, "\n")

	var output strings.Builder
	if err := Run([]string{"-config", config}, strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	want := "{\"url\":\"https://a.test.example.org/NEEDLE?q=needle#needle\",\"keep\":true}\n" +
		"{\"url\":\"a.test.example.org\"}\n"
	if output.String() != want {
		t.Fatalf("got %q, want %q", output.String(), want)
	}
}

func TestRejectUnsupportedWildcards(t *testing.T) {
	for _, config := range []string{
		`{"include":["*foo*"],"exclude":[]}`,
		`{"include":[],"exclude":["**"]}`,
		`{"include":[],"exclude":["*foo*bar*"]}`,
		`{"include":[],"exclude":["foo*"]}`,
	} {
		if _, err := LoadFilter(strings.NewReader(config)); err == nil {
			t.Errorf("expected invalid wildcard in %s", config)
		}
	}
}
