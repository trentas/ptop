package collector

import (
	"math/rand"
	"strings"
	"testing"
)

func TestSQLTemplate(t *testing.T) {
	const pg, my = false, true
	for _, tc := range []struct {
		mysql bool
		in    string
		want  string
	}{
		{pg, "SELECT * FROM users WHERE email = 'ana@example.com' AND cpf='123.456.789-09'", "select * from users where email = ? and cpf = ?"},
		{pg, "select  abalance\nfrom pgbench_accounts where aid = 4711;", "select abalance from pgbench_accounts where aid = ?;"},
		{pg, "SELECT $1::int + -5 - 3", "select ?::int + ? - ?"},
		{pg, "select a-1, b - -2.5e-3 from t1 limit -1", "select a - ?, b - ? from t1 limit ?"},
		{pg, "select 'it''s', E'a\\'b', U&'d\\0061t', B'01', x'ff', $$bo'dy$$, $tag$ $$ x $tag$", "select ?, ?, ?, ?, ?, ?, ?"},
		{pg, "select 1 /* user 42 /* nested */ 'x' */ + 2 -- ana@example.com\n from t", "select ? + ? from t"},
		{pg, `select "Name", count(*) from "T" where a in (1,2,3) and f(1,2) > 0`, `select "Name", count (*) from "T" where a in (?+) and f (?, ?) > ?`},
		{pg, "insert into t (a,b) values (1,'x'),(2,'y'),(3,'z')", "insert into t (a, b) values (?+)"},
		{pg, "select 'a' 'b'", "select ?"},
		{pg, "select true, null, 0x1F, 1_000, .5", "select ?, ?, ?, ?, ?"},
		{pg, "select a ? 'k', b @> '{}'", "select a ?, b @> ?"},
		// A backslash: the reading that ends in a string is not what the server ran.
		{pg, `select 'C:\' , 'ana@example.com'`, "select ?, ?"},
		{pg, `select 'O\'Reilly', 5`, "select ?, ?"},
		{pg, `select "ana@example.com", "123", "a-b c" from t`, `select "?", "?", "a-b c" from t`},
		{my, "SELECT `a b` FROM t WHERE x = \"ana@example.com\" # 123.456.789-09\n AND y=?", "select `a b` from t where x = ? and y = ?"},
		{my, `select 'it\'s', "say \"hi\"", _utf8mb4'x', N'y'`, "select ?, ?, ?, ?"},
		{my, "select 5--3, 1 -- gone\n, 2", "select ? -- ?, ?, ?"},
		{my, "/*!40001 SQL_NO_CACHE */ select 1", "select ?"},
		{my, "select 12ab from t", "select ? from t"},
		{pg, "select ana\x00\x01b", "select ana ? b"},
	} {
		if got := newSQLTemplate([]byte(tc.in), tc.mysql, false); got.text != tc.want || got.cut != strings.HasSuffix(tc.want, "…") {
			t.Errorf("%s\n got  %q, cut %v\n want %q", tc.in, got.text, got.cut, tc.want)
		}
	}
}

// Every short text there is of these: where two readings of it hold and differ, the template
// is no more than what they share.
func TestSQLTemplateOfTwoReadings(t *testing.T) {
	const letters = `'\a-` // a comment can hide where the other reading is inside a string
	both := 0
	for n := 1; n <= 9; n++ {
		b := make([]byte, n)
		for i := range 1 << (2 * n) {
			for k := range b {
				b[k] = letters[i>>(2*k)&3]
			}
			x, xEnd := sqlTokens(string(b), pgModes[0])
			y, yEnd := sqlTokens(string(b), pgModes[1])
			if xEnd != sqlWhole || yEnd != sqlWhole || strings.Join(x, " ") == strings.Join(y, " ") {
				continue
			}
			both++
			got := newSQLTemplate(b, false, false)
			if words := strings.Count(got.text, "a"); !got.cut || words > strings.Count(strings.Join(x, " "), "a") || words > strings.Count(strings.Join(y, " "), "a") {
				t.Fatalf("%s: %q, read as %q and as %q", b, got.text, x, y)
			}
		}
	}
	if both == 0 {
		t.Fatal("no text has two readings: nothing was tested")
	}
	t.Logf("%d texts have two readings", both)
}

// How many values a list has, and how they are written, is no part of a statement's identity.
func TestSQLTemplateFingerprint(t *testing.T) {
	fp := func(s string, cut bool) string { return newSQLTemplate([]byte(s), false, cut).fingerprint }
	if fp("select * from t where a in (1,2)", false) != fp("SELECT *\nFROM t WHERE a IN ($1, $2, $3)", false) {
		t.Error("two lists are two templates")
	}
	if fp("select a from t", false) == fp("select b from t", false) {
		t.Error("two statements are one template")
	}
	if a, b := fp("insert into t values (1,'x'),(2,'yy", true), fp("insert into t values (1,'x'),(2", true); a != b {
		t.Error("where a list was cut is in the fingerprint")
	}
	long := newSQLTemplate([]byte("select "+strings.Repeat("column_name, ", 200)+"a from t"), false, false)
	if len(long.text) > sqlTemplateMost || !strings.HasSuffix(long.text, sqlCut) || long.cut {
		t.Errorf("%d bytes, cut %v: %q", len(long.text), long.cut, long.text[len(long.text)-20:])
	}
}

// No literal is in a template: statements made at random, of every way there is to write one,
// whole and cut anywhere, read by either server's rules.
func TestSQLTemplateHasNoLiteral(t *testing.T) {
	const email, cpf, name = "ana.souza@example.com", "123.456.789-09", "Oliveira"
	secrets := []string{"ana.souza", "example.com", "souza", "123.456", "456.789", "789-09", "oliveira"}
	rng := rand.New(rand.NewSource(1))
	pick := func(s ...string) string { return s[rng.Intn(len(s))] }
	for i := range 200_000 {
		mysql := i%2 == 1
		esc := rng.Intn(2) == 0 // the session's: what a client that quotes for it writes
		var b strings.Builder
		b.WriteString(pick("select a from t where x = ", "insert into t (a, b) values (", "update t set a = ", "/* q */ select ", "delete from t where b in ("))
		for range 1 + rng.Intn(5) {
			secret := pick(email, cpf, name, "O'"+name, name+`\`, `\`+name, name+`\' `+email, email+" -- "+cpf, "/* "+cpf, "\""+name+"\"", "$$"+name, "`"+name, "")
			quote := func(q string) string {
				s := strings.ReplaceAll(secret, q, q+q)
				if esc {
					s = strings.ReplaceAll(s, `\`, `\\`)
					if rng.Intn(2) == 0 {
						s = strings.ReplaceAll(s, q+q, `\`+q)
					}
				}
				return q + s + q
			}
			switch k := rng.Intn(6); {
			case k == 0 && !mysql && !strings.Contains(secret, "$"):
				b.WriteString("$x$" + secret + "$x$")
			case k == 1 && !mysql:
				b.WriteString("E'" + strings.ReplaceAll(strings.ReplaceAll(secret, `\`, `\\`), "'", `\'`) + "'")
			case k == 2 && mysql:
				b.WriteString(quote(`"`))
			case k == 3 && !strings.Contains(secret, "/*"):
				b.WriteString("/* " + secret + " */ 1")
			case k == 4:
				b.WriteString("1 -- " + secret + "\n")
			default:
				b.WriteString(quote("'"))
			}
			b.WriteString(pick(" and y = ", ", ", " or z like ", "), ("))
		}
		b.WriteString("5")
		text, cut := b.String(), false
		if rng.Intn(3) == 0 {
			text, cut = text[:rng.Intn(len(text))], true
		}
		got := strings.ToLower(newSQLTemplate([]byte(text), mysql, cut).text)
		for _, s := range secrets {
			if strings.Contains(got, s) {
				t.Fatalf("%q is in the template\n of  %s\n got %s (mysql %v, escapes %v, cut %v)", s, text, got, mysql, esc, cut)
			}
		}
	}
}

func FuzzSQLTemplate(f *testing.F) {
	f.Add([]byte(`select 'a\', "b" -- c`), true, false)
	f.Fuzz(func(t *testing.T, text []byte, mysql, cut bool) {
		a := newSQLTemplate(text, mysql, cut)
		if len(a.text) > sqlTemplateMost || strings.ContainsAny(a.text, `'\\`) {
			t.Fatalf("%q", a.text)
		}
	})
}
