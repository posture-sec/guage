package run

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// goldenFormats are the reports every scenario runner writes and compares, one file each.
var goldenFormats = []string{".text", ".json", ".markdown"}

// expectedGoldenNames is every name that owns a set of golden files: the Appendix B scenarios,
// the coordinator scenarios, and the report package's sample.
func expectedGoldenNames() []string {
	return append(scenarioNames(), "sample")
}

// goldenSetProblems reads dir and returns one message per expected name that is missing a
// format, per golden file whose name is not expected, and per name whose set is incomplete.
// It only reads the directory: no -update, no writes, no network.
func goldenSetProblems(dir string, expected []string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	present := map[string]map[string]bool{}
	for _, entry := range entries {
		file := entry.Name()
		if !strings.HasSuffix(file, ".golden") {
			continue
		}
		base := strings.TrimSuffix(file, ".golden")
		format := filepath.Ext(base)
		name := strings.TrimSuffix(base, format)
		if present[name] == nil {
			present[name] = map[string]bool{}
		}
		present[name][format] = true
	}

	var problems []string
	want := map[string]bool{}
	for _, name := range expected {
		want[name] = true
		for _, format := range goldenFormats {
			if !present[name][format] {
				problems = append(problems, name+": missing "+name+format+".golden")
			}
		}
	}
	for name, formats := range present {
		if !want[name] {
			problems = append(problems, name+": golden files for a name no test reads")
			continue
		}
		for format := range formats {
			known := false
			for _, f := range goldenFormats {
				known = known || f == format
			}
			if !known {
				problems = append(problems, name+": unexpected format "+format)
			}
		}
	}
	sort.Strings(problems)
	return problems, nil
}

// Task 7.133: the golden suite compares whichever files exist, so a scenario that lost one of
// its reports would still pass. This asserts every expected name has the whole set.
func TestGoldenPairsAreComplete(t *testing.T) {
	t.Parallel()
	expected := expectedGoldenNames()
	problems, err := goldenSetProblems(goldenDir, expected)
	if err != nil {
		t.Fatalf("reading %s: %v", goldenDir, err)
	}
	if len(problems) > 0 {
		t.Fatalf("incomplete golden sets:\n%s", strings.Join(problems, "\n"))
	}
	if got, want := len(expected), 21; got != want {
		t.Fatalf("expected %d golden names (18 Appendix B scenarios, 2 coordinator scenarios, sample), got %d: %v", want, got, expected)
	}

	t.Run("a missing half names the scenario", func(t *testing.T) {
		t.Parallel()
		copyDir := t.TempDir()
		entries, err := os.ReadDir(goldenDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			data, err := os.ReadFile(filepath.Join(goldenDir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(copyDir, entry.Name()), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Rename one half, as a partial -update or a careless rename would leave it.
		from := filepath.Join(copyDir, "3-high-threshold-unreachable.json.golden")
		if err := os.Rename(from, filepath.Join(copyDir, "3-high-threshold-unreachable.json.golden.bak")); err != nil {
			t.Fatal(err)
		}
		problems, err := goldenSetProblems(copyDir, expected)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"3-high-threshold-unreachable: missing 3-high-threshold-unreachable.json.golden"}
		if strings.Join(problems, "\n") != strings.Join(want, "\n") {
			t.Fatalf("problems = %q, want %q", problems, want)
		}
	})

	t.Run("a half with no scenario is named", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		for _, name := range expected {
			for _, format := range goldenFormats {
				if err := os.WriteFile(filepath.Join(dir, name+format+".golden"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "99-removed-scenario.text.golden"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		problems, err := goldenSetProblems(dir, expected)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"99-removed-scenario: golden files for a name no test reads"}
		if strings.Join(problems, "\n") != strings.Join(want, "\n") {
			t.Fatalf("problems = %q, want %q", problems, want)
		}
	})
}
