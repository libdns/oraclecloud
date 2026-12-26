// Package txtrdata converts between plain TXT values and the presentation
// format of TXT RDATA described in RFC 1035, section 5.1.
package txtrdata

import (
	"fmt"
	"strings"
)

// maxStringLen is the most bytes that one DNS character-string can hold.
const maxStringLen = 255

// Format converts a plain TXT value into presentation format. It splits the
// value into quoted strings of at most 255 bytes, and escapes quotes,
// backslashes and every byte outside printable ASCII.
func Format(text string) string {
	var out strings.Builder
	out.WriteByte('"')
	for i := 0; i < len(text); i++ {
		if i > 0 && i%maxStringLen == 0 {
			out.WriteString(`" "`)
		}
		switch c := text[i]; {
		case c == '"' || c == '\\':
			out.WriteByte('\\')
			out.WriteByte(c)
		case c < 0x20 || c > 0x7e:
			fmt.Fprintf(&out, `\%03d`, c)
		default:
			out.WriteByte(c)
		}
	}
	out.WriteByte('"')
	return out.String()
}

// Parse converts TXT RDATA in presentation format into a single plain value.
// Multiple strings are joined without a separator. RDATA that has no quoted
// strings is treated as one string, so its spaces are kept.
func Parse(input string) (string, error) {
	input = strings.TrimSpace(input)
	if !strings.HasPrefix(input, `"`) {
		text, _, err := unescape(input, false)
		return text, err
	}

	var out strings.Builder
	for input != "" {
		if input[0] != '"' {
			return "", fmt.Errorf("unexpected data after a quoted string in TXT RDATA: %q", input)
		}
		text, rest, err := unescape(input[1:], true)
		if err != nil {
			return "", err
		}
		out.WriteString(text)
		input = strings.TrimSpace(rest)
	}
	return out.String(), nil
}

// unescape decodes input up to the closing quote, if quoted, or else up to its
// end. It returns the decoded text and whatever follows the closing quote.
func unescape(input string, quoted bool) (text, rest string, err error) {
	var out strings.Builder
	for i := 0; i < len(input); i++ {
		switch c := input[i]; {
		case c == '"' && quoted:
			return out.String(), input[i+1:], nil
		case c != '\\':
			out.WriteByte(c)
		case i+1 == len(input):
			return "", "", fmt.Errorf("TXT RDATA ends with an incomplete escape")
		case !isDigit(input[i+1]):
			i++
			out.WriteByte(input[i])
		default:
			if i+3 >= len(input) || !isDigit(input[i+2]) || !isDigit(input[i+3]) {
				return "", "", fmt.Errorf("incomplete decimal escape in TXT RDATA")
			}
			value := int(input[i+1]-'0')*100 + int(input[i+2]-'0')*10 + int(input[i+3]-'0')
			if value > 255 {
				return "", "", fmt.Errorf(`decimal escape \%s in TXT RDATA is out of range`, input[i+1:i+4])
			}
			out.WriteByte(byte(value))
			i += 3
		}
	}
	if quoted {
		return "", "", fmt.Errorf("unterminated quoted string in TXT RDATA")
	}
	return out.String(), "", nil
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}
