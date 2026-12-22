package main

// Guards for the release workflow (.github/workflows/build.yml). Regression
// test for review N3: a git tag name may contain $( ), ; or |, so an
// expression like ${{ github.ref_name }} written straight into a run: script
// is script injection in the job that holds the release token. Expressions
// belong in env:, no checkout leaves the token in .git/config, and every
// action is pinned to a commit: a moved tag would run foreign code with the
// release token.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readWorkflow(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(".github/workflows/build.yml")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(data), "\n")
}

// indentOf counts the leading spaces of a YAML line.
func indentOf(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}

func TestWorkflow_NoExpressionsInRun(t *testing.T) {
	lines := readWorkflow(t)
	runs := 0
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		// "run: …" or "- run: …" starts a script.
		key := strings.TrimPrefix(trimmed, "- ")
		if !strings.HasPrefix(key, "run:") {
			continue
		}
		runs++
		if strings.Contains(key, "${{") {
			t.Errorf("line %d: expression in a one-line run: %s", i+1, trimmed)
		}
		base := indentOf(lines[i])
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) == "" {
				continue
			}
			if indentOf(lines[j]) <= base {
				break
			}
			if strings.Contains(lines[j], "${{") {
				t.Errorf("line %d: expression inside a run: script, pass it through env: %s", j+1, strings.TrimSpace(lines[j]))
			}
		}
	}
	if runs < 5 {
		t.Fatalf("found only %d run: steps; is the workflow parser still right?", runs)
	}
}

func TestWorkflow_CheckoutWithoutPersistedCredentials(t *testing.T) {
	lines := readWorkflow(t)
	checkouts := 0
	for i, line := range lines {
		if !strings.Contains(line, "uses: actions/checkout@") {
			continue
		}
		checkouts++
		// The step ends at the next "- " item on the step level or less.
		stepIndent := indentOf(line) - 2
		found := false
		for j := i + 1; j < len(lines); j++ {
			l := lines[j]
			if strings.TrimSpace(l) == "" {
				continue
			}
			if indentOf(l) <= stepIndent {
				break
			}
			if strings.TrimSpace(l) == "persist-credentials: false" {
				found = true
			}
		}
		if !found {
			t.Errorf("line %d: checkout without persist-credentials: false", i+1)
		}
	}
	if checkouts != 3 {
		t.Errorf("found %d checkouts, want 3 (verify, build, release)", checkouts)
	}
}

// setup-go must install the version of go.mod (it sets GOTOOLCHAIN=local, so
// an older patch from the runner fails instead of switching up) and must not
// restore a cache: that would skip tests with stored results and feed
// release builds.
func TestWorkflow_SetupGo(t *testing.T) {
	lines := readWorkflow(t)
	setups := 0
	for i, line := range lines {
		if !strings.Contains(line, "uses: actions/setup-go@") {
			continue
		}
		setups++
		stepIndent := indentOf(line) - 2
		with := map[string]bool{}
		for _, l := range lines[i+1:] {
			if strings.TrimSpace(l) == "" {
				continue
			}
			if indentOf(l) <= stepIndent {
				break
			}
			with[strings.TrimSpace(l)] = true
		}
		for _, want := range []string{"go-version-file: go.mod", "cache: false"} {
			if !with[want] {
				t.Errorf("line %d: setup-go without %q", i+1, want)
			}
		}
	}
	if setups != 2 {
		t.Errorf("found %d setup-go steps, want 2 (verify, build)", setups)
	}
}

// pinnedAction is "uses: owner/repo@<40 hex> # vX.Y.Z". The comment keeps the
// version readable; update both together.
var pinnedAction = regexp.MustCompile(`^uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)

func TestWorkflow_ActionsPinnedToCommit(t *testing.T) {
	uses := 0
	for i, line := range readWorkflow(t) {
		key := strings.TrimPrefix(strings.TrimSpace(line), "- ")
		if !strings.HasPrefix(key, "uses:") {
			continue
		}
		uses++
		if !pinnedAction.MatchString(key) {
			t.Errorf("line %d: action not pinned to a full commit SHA with a version comment: %s", i+1, key)
		}
	}
	if uses < 8 {
		t.Fatalf("found only %d uses: lines; is the workflow parser still right?", uses)
	}
}
