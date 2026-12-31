package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// ─── A statement without its literals (#213) ────────────────────────────────
//
// The template is all of a statement that leaves ptop, so what cannot be told from a
// literal is taken for one. Whether a backslash ends a string depends on the session
// (standard_conforming_strings, NO_BACKSLASH_ESCAPES), which the text does not say: read
// the wrong way, the end of one string is the start of the next, and the literals are what
// is left outside. So the text is read each way it can be, and where two readings hold and
// differ, the template ends at what they share.

// sqlTemplateMost is the longest template published, in bytes.
const sqlTemplateMost = 512

// sqlCut ends a template that is not all of its statement.
const sqlCut = " …"

// sqlTemplate is a statement's template. The fingerprint is of all of it, and the text of at
// most sqlTemplateMost bytes.
type sqlTemplate struct {
	fingerprint, text string
	cut               bool // the statement goes on: the fingerprint is of its start
}

// sqlMode is one way to read a statement.
type sqlMode struct {
	mysql        bool
	escSingle    bool // a backslash escapes in '…'
	escDouble    bool // and in "…"
	doubleString bool // "…" is a string, and no name
}

var (
	pgModes = []sqlMode{{}, {escSingle: true}}
	myModes = []sqlMode{
		{mysql: true, escSingle: true, escDouble: true, doubleString: true},
		{mysql: true, doubleString: true},
		{mysql: true, escSingle: true, doubleString: true}, // ANSI_QUOTES: it is a name, and is not said
	}
)

// newSQLTemplate reads a statement. cut says that text is only its start.
func newSQLTemplate(text []byte, mysql, cut bool) sqlTemplate {
	modes := pgModes
	if mysql {
		modes = myModes
	}
	if strings.IndexByte(string(text), '\\') < 0 {
		modes = modes[:1] // they read it alike
	}
	var kept [][]string
	for _, m := range modes {
		tokens, end := sqlTokens(string(text), m)
		if end == sqlInvalid || end == sqlOpen && !cut {
			continue // the server would not have run it
		}
		kept = append(kept, tokens)
	}
	if len(kept) == 0 {
		return finishSQL(nil, true)
	}
	tokens := kept[0]
	for _, k := range kept[1:] {
		n := 0
		for n < len(tokens) && n < len(k) && tokens[n] == k[n] {
			n++
		}
		if n < len(tokens) || n < len(k) {
			tokens, cut = tokens[:n], true
		}
	}
	if cut && len(tokens) > 0 {
		tokens = tokens[:len(tokens)-1] // the last can be a part of one
	}
	return finishSQL(tokens, cut)
}

func finishSQL(tokens []string, cut bool) sqlTemplate {
	tokens = foldSQLLists(tokens)
	if cut {
		for len(tokens) > 0 && strings.Contains("(?+),", tokens[len(tokens)-1]) {
			tokens = tokens[:len(tokens)-1] // how far into a list it was cut is no part of it
		}
	}
	var b strings.Builder
	prev := ""
	for _, t := range tokens {
		if prev != "" && !tightSQL(prev, t) {
			b.WriteByte(' ')
		}
		b.WriteString(t)
		prev = t
	}
	full := b.String()
	if cut {
		full += sqlCut
	}
	sum := sha256.Sum256([]byte(full))
	out := sqlTemplate{fingerprint: hex.EncodeToString(sum[:8]), text: full, cut: cut}
	if len(full) > sqlTemplateMost {
		out.text = strings.ToValidUTF8(full[:sqlTemplateMost-len(sqlCut)], "") + sqlCut
	}
	return out
}

func tightSQL(prev, next string) bool {
	switch next {
	case ",", ")", ".", ";", "]", "::", "[":
		return true
	}
	switch prev {
	case "(", ".", "[", "::":
		return true
	}
	return false
}

// foldSQLLists makes a list of literals one, whatever its length, and so a list of those: an
// IN of three and one of four are one template.
func foldSQLLists(in []string) []string {
	var out []string
	for i := 0; i < len(in); i++ {
		out = append(out, in[i])
		if in[i] != ")" {
			continue
		}
		// "( ? , ? )" ends here.
		at := len(out) - 2
		for at > 0 && (out[at] == "?" || out[at] == ",") {
			at--
		}
		if at < 0 || out[at] != "(" || at == len(out)-2 || at > 0 && isSQLName(out[at-1]) && !sqlListAfter[out[at-1]] {
			continue // nothing in it, or the arguments of a function
		}
		out = append(out[:at], "(?+)")
		if n := len(out); n >= 3 && out[n-2] == "," && out[n-3] == "(?+)" {
			out = out[:n-2] // one more row
		}
	}
	return out
}

// sqlListAfter is the words a list can come after. After another name, it is what a
// function takes.
var sqlListAfter = map[string]bool{"in": true, "values": true, "value": true, "any": true, "all": true, "row": true}

func isSQLName(s string) bool { return s != "" && (sqlNameStart(s[0]) || s[0] == '"' || s[0] == '`') }

func sqlNameStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= 0x80
}
func sqlDigit(c byte) bool    { return c >= '0' && c <= '9' }
func sqlNameByte(c byte) bool { return sqlNameStart(c) || sqlDigit(c) || c == '$' }

// How a reading of a statement ends.
type sqlEnd int

const (
	sqlWhole   sqlEnd = iota
	sqlOpen           // inside a string, a name or a comment
	sqlInvalid        // a backslash outside of them, which no SQL has
)

// sqlTokens is the statement's tokens, a literal as "?".
func sqlTokens(s string, m sqlMode) (out []string, end sqlEnd) {
	i := 0
	literal := func() {
		if n := len(out); n == 0 || out[n-1] != "?" { // two strings in a row are one
			out = append(out, "?")
		}
	}
	// quoted moves i past what is between q and its end, the first q at i.
	quoted := func(q byte, esc bool) bool {
		for i++; i < len(s); i++ {
			switch {
			case esc && s[i] == '\\':
				i++
			case s[i] == q && i+1 < len(s) && s[i+1] == q:
				i++
			case s[i] == q:
				i++
				return true
			}
		}
		i = len(s)
		return false
	}
	for i < len(s) {
		c := s[i]
		rest := s[i:]
		switch {
		case c == ' ' || c >= '\t' && c <= '\r' || c == 0:
			i++
		case strings.HasPrefix(rest, "--") && (!m.mysql || len(rest) == 2 || rest[2] <= ' '), m.mysql && c == '#':
			n := strings.IndexByte(rest, '\n')
			if n < 0 {
				return out, sqlWhole
			}
			i += n
		case strings.HasPrefix(rest, "/*"): // MySQL's /*! … */ is code: gone with the comments
			depth := 1
			for i += 2; depth > 0; {
				switch {
				case i >= len(s):
					return out, sqlOpen
				case strings.HasPrefix(s[i:], "*/"):
					depth--
					i += 2
				case !m.mysql && strings.HasPrefix(s[i:], "/*"):
					depth++
					i += 2
				default:
					i++
				}
			}
		case c == '\'':
			if !quoted(c, m.escSingle) {
				literal()
				return out, sqlOpen
			}
			literal()
		case c == '"' && m.doubleString:
			if !quoted(c, m.escDouble) {
				literal()
				return out, sqlOpen
			}
			literal()
		case c == '"' || c == '`' && m.mysql:
			from := i
			if !quoted(c, false) {
				return out, sqlOpen
			}
			out = append(out, quotedSQLName(s[from:i]))
		case c == '$' && !m.mysql:
			if i+1 < len(s) && sqlDigit(s[i+1]) { // a parameter
				for i++; i < len(s) && sqlDigit(s[i]); i++ {
				}
				literal()
				break
			}
			tag := 1
			for tag < len(rest) && rest[tag] != '$' && sqlNameByte(rest[tag]) {
				tag++
			}
			if tag >= len(rest) || rest[tag] != '$' {
				literal() // no SQL: not said
				i++
				break
			}
			end := strings.Index(rest[tag+1:], rest[:tag+1])
			literal()
			if end < 0 {
				return out, sqlOpen
			}
			i += end + 2*(tag+1)
		case sqlDigit(c) || c == '.' && i+1 < len(s) && sqlDigit(s[i+1]):
			// All that is joined to a digit is the number's: 0x1F, 1e5, 1_000, and what no
			// server reads as one.
			for i < len(s) && (sqlNameByte(s[i]) || s[i] == '.' || (s[i] == '+' || s[i] == '-') && (s[i-1] == 'e' || s[i-1] == 'E')) {
				i++
			}
			literal()
		case sqlNameStart(c):
			from := i
			for i < len(s) && sqlNameByte(s[i]) {
				i++
			}
			word := strings.ToLower(s[from:i])
			if i < len(s) && (s[i] == '\'' || s[i] == '"' && m.doubleString) && (len(word) == 1 || word[0] == '_' && m.mysql) {
				// E'…', B'…', X'…', N'…', _utf8mb4'…'
				if !quoted(s[i], word == "e" || m.escSingle && word != "b" && word != "x") {
					literal()
					return out, sqlOpen
				}
				literal()
				break
			}
			if !m.mysql && word == "u" && strings.HasPrefix(s[i:], "&'") {
				i++
				if !quoted('\'', false) {
					literal()
					return out, sqlOpen
				}
				literal()
				break
			}
			if word == "null" || word == "true" || word == "false" {
				literal()
				break
			}
			out = append(out, strings.ToValidUTF8(word, "\uFFFD"))
		case c == '?' && m.mysql:
			literal()
			i++
		case strings.HasPrefix(rest, "::"):
			out = append(out, "::")
			i += 2
		case strings.IndexByte("(),;.[]", c) >= 0:
			out = append(out, string(c))
			i++
		case c == '\\':
			return out, sqlInvalid
		case strings.IndexByte("+-*/<>=~!@#%^&|:?", c) >= 0:
			from := i
			for i < len(s) && strings.IndexByte("+-*/<>=~!@#%^&|:?", s[i]) >= 0 && !(m.mysql && s[i] == '?') &&
				(i == from || !strings.HasPrefix(s[i:], "/*") && !strings.HasPrefix(s[i:], "--") && !(m.mysql && s[i] == '#')) {
				i++
			}
			op := s[from:i]
			// A sign is its number's.
			if i < len(s) && (op == "-" || op == "+") && (sqlDigit(s[i]) || s[i] == '.') && signSQL(out) {
				break
			}
			out = append(out, op)
		default: // no SQL has it: not said
			literal()
			i++
		}
	}
	return out, sqlWhole
}

// quotedSQLName is a name in quotes, or "?" in them where it is not written as names are: an
// alias can be any text.
func quotedSQLName(q string) string {
	for i := 1; i < len(q)-1; i++ {
		if c := q[i]; !(sqlNameStart(c) || i > 1 && (sqlNameByte(c) || c == ' ' || c == '-')) {
			return q[:1] + "?" + q[:1]
		}
	}
	return strings.ToValidUTF8(q, "\uFFFD")
}

// signSQL says whether a - after these tokens is a number's sign, and not a subtraction.
func signSQL(before []string) bool {
	if len(before) == 0 {
		return true
	}
	last := before[len(before)-1]
	return !(last == "?" || last == ")" || last == "]" || isSQLName(last) && !sqlListAfter[last] && !sqlBeforeValue[last])
}

var sqlBeforeValue = map[string]bool{"select": true, "limit": true, "offset": true, "and": true, "or": true, "not": true, "between": true,
	"then": true, "else": true, "when": true, "like": true, "set": true, "return": true, "returning": true, "by": true, "interval": true}
