package txtrdata

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name, input, want string
	}{
		{"empty", ``, ``},
		{"empty string", `""`, ``},
		{"unquoted", `plain value`, `plain value`},
		{"unquoted with a quote inside", `foo"bar`, `foo"bar`},
		{"quoted", `"hello world"`, `hello world`},
		{"several strings", `"one " "two"`, `one two`},
		{"strings without a gap", `"one""two"`, `onetwo`},
		{"escaped quote and backslash", `"say \"hi\" \\ bye"`, `say "hi" \ bye`},
		{"escaped semicolon", `"v=DMARC1\; p=none"`, `v=DMARC1; p=none`},
		{"decimal escapes", `"caf\195\169"`, "caf\xc3\xa9"},
		{"unquoted decimal escape", `del\127`, "del\x7f"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.input)
			if err != nil {
				t.Fatalf("Parse(%q) error = %v", tt.input, err)
			}
			if got != tt.want {
				t.Fatalf("Parse(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseRejectsMalformedRDATA(t *testing.T) {
	for _, input := range []string{
		`"open`,
		`"done" trailing`,
		`"short\12"`,
		`"range\256"`,
		`tail\`,
	} {
		if got, err := Parse(input); err == nil {
			t.Errorf("Parse(%q) = %q, want an error", input, got)
		}
	}
}

func TestFormat(t *testing.T) {
	tests := []struct {
		name, input, want string
	}{
		{"empty", ``, `""`},
		{"plain", `hello world`, `"hello world"`},
		{"quotes are part of the value", `"quoted"`, `"\"quoted\""`},
		{"backslash", `back\slash`, `"back\\slash"`},
		{"control byte", "del: \x7f", `"del: \127"`},
		{"non-ASCII", "caf\xc3\xa9", `"caf\195\169"`},
		{"255 bytes", strings.Repeat("a", 255), `"` + strings.Repeat("a", 255) + `"`},
		{"256 bytes", strings.Repeat("a", 256), `"` + strings.Repeat("a", 255) + `" "a"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Format(tt.input); got != tt.want {
				t.Fatalf("Format(%q) = %s, want %s", tt.input, got, tt.want)
			}
		})
	}
}

func FuzzRoundTrip(f *testing.F) {
	for _, seed := range []string{"", "plain", `"quoted"`, `back\slash`, "caf\xc3\xa9", strings.Repeat("a", 300), " spaces "} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got, err := Parse(Format(text))
		if err != nil {
			t.Fatalf("Parse(Format(%q)) error = %v", text, err)
		}
		if got != text {
			t.Fatalf("Parse(Format(%q)) = %q", text, got)
		}
	})
}
