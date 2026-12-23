package sep1

import (
	"strings"
	"testing"
)

// testParseIdentityFieldTypes runs as the FieldTypes subtest of TestParseRejectsAnIdentityKeyOfTheWrongType, so the generated test count is unchanged. It pins the TOML shapes Parse refuses for each string
// field (a table or an array where a scalar is expected) and the zero-width
// characters it must strip from a kept value before a fact reaches a report.
func testParseIdentityFieldTypes(t *testing.T) {
	t.Parallel()

	fields := []string{"NETWORK_PASSPHRASE", "SIGNING_KEY", "HORIZON_URL", "VERSION"}
	for _, field := range fields {
		shapes := map[string]string{
			"table":        "[" + field + "]\nleaked_marker = \"payload\"\n",
			"inline table": field + " = { leaked_marker = \"payload\" }\n",
			"array":        field + " = [\"leaked_marker\"]\n",
			"array of two": field + " = [\"leaked_marker\", \"payload\"]\n",
		}
		for shape, body := range shapes {
			t.Run(field+" as "+shape, func(t *testing.T) {
				t.Parallel()
				id, step, detail := Parse([]byte(body))
				if step != StepParse {
					t.Fatalf("Parse step = %v (%q), want parse", step, detail)
				}
				if id.Recognized() {
					t.Fatalf("identity = %+v, want nothing kept from a refused document", id)
				}
				// The decoder's own message can quote the hostile line.
				if strings.Contains(detail, "leaked_marker") || strings.Contains(detail, "payload") || strings.Contains(detail, field) {
					t.Fatalf("detail = %q, want a generic failure that does not repeat the body", detail)
				}
			})
		}
	}

	t.Run("zero-width characters are stripped from every kept value", func(t *testing.T) {
		t.Parallel()
		body := "VERSION = \"1.0\\u200d\"\n" +
			"SIGNING_KEY = \"abc\\u200b\"\n" +
			"NETWORK_PASSPHRASE = \"" + testnetPass + "\\u2060\"\n" +
			"HORIZON_URL = \"https://horizon.example\\ufeff\"\n" +
			"ACCOUNTS = [\"" + validAccount + "\"]\n"
		id, step, detail := Parse([]byte(body))
		if step != StepOK {
			t.Fatalf("Parse step = %v (%q), want ok", step, detail)
		}
		for name, got := range map[string]*string{
			"NetworkPassphrase": id.NetworkPassphrase,
			"SigningKey":        id.SigningKey,
			"HorizonURL":        id.HorizonURL,
			"Version":           id.Version,
		} {
			if got == nil {
				t.Fatalf("%s = nil, want the recognised key kept", name)
			}
		}
		if id.Accounts == nil {
			t.Fatal("Accounts = nil, want the recognised key kept")
		}
		want := map[string]struct{ got, want string }{
			"Version":           {*id.Version, "1.0"},
			"SigningKey":        {*id.SigningKey, "abc"},
			"NetworkPassphrase": {*id.NetworkPassphrase, testnetPass},
			"HorizonURL":        {*id.HorizonURL, "https://horizon.example"},
		}
		for name, c := range want {
			if c.got != c.want {
				t.Fatalf("%s = %q, want exactly %q", name, c.got, c.want)
			}
		}
	})
}
