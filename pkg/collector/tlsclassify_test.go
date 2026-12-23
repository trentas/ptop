package collector

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func classifyString(s string) map[DataClass]uint64 {
	var counts [numDataClasses]uint64
	classifyPlaintext([]byte(s), &counts)
	out := map[DataClass]uint64{}
	for c, n := range counts {
		if n > 0 {
			out[DataClass(c)] = n
		}
	}
	return out
}

// ─── Generators of valid values ────────────────────────────────────────────

func genCPF(r *rand.Rand) string {
	var d [11]byte
	for {
		for i := range 9 {
			d[i] = byte('0' + r.IntN(10))
		}
		if !allSame(d[:9]) {
			break
		}
	}
	d[9] = byte('0' + cpfDigit(d[:], 9))
	d[10] = byte('0' + cpfDigit(d[:], 10))
	return string(d[:])
}

func fmtCPF(s string) string { return s[0:3] + "." + s[3:6] + "." + s[6:9] + "-" + s[9:] }

func genCNPJ(r *rand.Rand, alnum bool) string {
	const digits = "0123456789"
	const chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	var d [14]byte
	for {
		letter := false
		for i := range 12 {
			if alnum {
				d[i] = chars[r.IntN(len(chars))]
				letter = letter || isUpperByte(d[i])
			} else {
				d[i] = digits[r.IntN(10)]
			}
		}
		if alnum && !letter || allSame(d[:12]) {
			continue
		}
		break
	}
	var v [14]int
	for i := range 12 {
		v[i] = int(d[i]) - 48
	}
	v[12] = cnpjDigit(v[:], cnpjFirstWeights[:])
	d[12] = byte('0' + v[12])
	v[13] = cnpjDigit(v[:], cnpjSecondWeights[:])
	d[13] = byte('0' + v[13])
	return string(d[:])
}

func fmtCNPJ(s string) string {
	return s[0:2] + "." + s[2:5] + "." + s[5:8] + "/" + s[8:12] + "-" + s[12:]
}

// genCard draws a Visa or Mastercard number, Luhn valid.
func genCard(r *rand.Rand) string {
	var d [16]byte
	if r.IntN(2) == 0 {
		d[0] = '4'
	} else {
		d[0], d[1] = '5', byte('1'+r.IntN(5))
	}
	start := 1
	if d[0] == '5' {
		start = 2
	}
	for i := start; i < 15; i++ {
		d[i] = byte('0' + r.IntN(10))
	}
	for c := byte('0'); c <= '9'; c++ {
		d[15] = c
		if luhn(d[:]) {
			break
		}
	}
	return string(d[:])
}

func groupCard(s string, sep string) string {
	return s[0:4] + sep + s[4:8] + sep + s[8:12] + sep + s[12:16]
}

func genIBAN(r *rand.Rand, country string) string {
	n := ibanLengths[[2]byte{country[0], country[1]}]
	bban := make([]byte, n-4)
	for i := range bban {
		bban[i] = byte('0' + r.IntN(10))
	}
	rem := 0
	for _, c := range string(bban) + country + "00" {
		if c >= 'A' && c <= 'Z' {
			rem = (rem*100 + int(c-'A') + 10) % 97
		} else {
			rem = (rem*10 + int(c-'0')) % 97
		}
	}
	return fmt.Sprintf("%s%02d%s", country, 98-rem, bban)
}

func spaceIBAN(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func genJWT(r *rand.Rand) string {
	return b64url(`{"alg":"HS256","typ":"JWT"}`) + "." + b64url(fmt.Sprintf(`{"sub":"%d"}`, r.Int64())) + "." + b64url(fmt.Sprint(r.Int64()))
}

func genAlnum(r *rand.Rand, n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.IntN(len(chars))]
	}
	return string(b)
}

// ─── Each class ────────────────────────────────────────────────────────────

func TestClassifyEachClass(t *testing.T) {
	jwt := b64url(`{"alg":"RS256","kid":"k1"}`) + "." + b64url(`{"sub":"42","exp":1}`) + ".c2lnbmF0dXJl"
	cases := []struct {
		name string
		in   string
		want map[DataClass]uint64
	}{
		{"cpf formatted", `{"cpf":"529.982.247-25"}`, map[DataClass]uint64{DataClassCPF: 1}},
		{"cpf bare", `cpf=52998224725&x=1`, map[DataClass]uint64{DataClassCPF: 1}},
		{"cpf half punctuated", `529982247-25`, map[DataClass]uint64{DataClassCPF: 1}},
		{"cpf wrong check digit", `529.982.247-26`, map[DataClass]uint64{}},
		{"cpf one digit repeated", `111.111.111-11`, map[DataClass]uint64{}},
		{"cpf inside a longer number", `152998224725`, map[DataClass]uint64{}},
		{"cpf glued to a word", `id52998224725`, map[DataClass]uint64{}},
		{"cnpj formatted", `11.222.333/0001-81`, map[DataClass]uint64{DataClassCNPJ: 1}},
		{"cnpj bare", `"11222333000181"`, map[DataClass]uint64{DataClassCNPJ: 1}},
		{"cnpj wrong check digit", `11.222.333/0001-82`, map[DataClass]uint64{}},
		{"email", `to: jane.doe+tag@example.com.br, cc`, map[DataClass]uint64{DataClassEmail: 1}},
		{"email with underscore", `a_b@x.io`, map[DataClass]uint64{DataClassEmail: 1}},
		{"email trailing dot", `mail jane@example.com.`, map[DataClass]uint64{DataClassEmail: 1}},
		{"email no tld", `user@localhost`, map[DataClass]uint64{}},
		{"email one-letter tld", `user@example.c`, map[DataClass]uint64{}},
		{"visa", `4111111111111111`, map[DataClass]uint64{DataClassCard: 1}},
		{"visa spaced", `card 4111 1111 1111 1111 exp`, map[DataClass]uint64{DataClassCard: 1}},
		{"mastercard dashed", `5555-5555-5555-4444`, map[DataClass]uint64{DataClassCard: 1}},
		{"amex", `378282246310005`, map[DataClass]uint64{DataClassCard: 1}},
		{"discover", `6011111111111117`, map[DataClass]uint64{DataClassCard: 1}},
		{"card then a quantity", `4111 1111 1111 1111 2 units`, map[DataClass]uint64{DataClassCard: 1}},
		{"card failing luhn", `4111111111111112`, map[DataClass]uint64{}},
		{"millisecond timestamp", `"ts":1766483200123`, map[DataClass]uint64{}},
		{"visa of the wrong length", `411111111111111`, map[DataClass]uint64{}},
		{"iban compact", `DE89370400440532013000`, map[DataClass]uint64{DataClassIBAN: 1}},
		{"iban spaced", `iban: GB82 WEST 1234 5698 7654 32;`, map[DataClass]uint64{DataClassIBAN: 1}},
		{"iban wrong check", `DE89370400440532013001`, map[DataClass]uint64{}},
		{"iban wrong length", `DE8937040044053201300`, map[DataClass]uint64{}},
		{"phone +55", `+55 11 98765-4321`, map[DataClass]uint64{DataClassPhoneBR: 1}},
		{"phone +55 compact", `+5511987654321`, map[DataClass]uint64{DataClassPhoneBR: 1}},
		{"phone parentheses landline", `(21) 3456-7890`, map[DataClass]uint64{DataClassPhoneBR: 1}},
		{"phone area code and dash", `tel 11 98765-4321.`, map[DataClass]uint64{DataClassPhoneBR: 1}},
		{"phone bare digits", `11987654320`, map[DataClass]uint64{}},
		{"phone bad area code", `(10) 98765-4321`, map[DataClass]uint64{}},
		{"phone mobile without the 9", `(11) 8765-4321`, map[DataClass]uint64{}},
		{"jwt", "Authorization: Bearer " + jwt + "\r\n", map[DataClass]uint64{DataClassJWT: 1}},
		{"jwt header not json", b64url(`xalgx`) + "." + b64url(`{"a":1}`) + ".sig", map[DataClass]uint64{}},
		{"aws key", `AKIAIOSFODNN7EXAMPLE`, map[DataClass]uint64{DataClassAWSAccessKey: 1}},
		{"aws temporary key", `Credential=ASIAIOSFODNN7EXAMPLE/20261223/us-east-1`, map[DataClass]uint64{DataClassAWSAccessKey: 1}},
		{"aws key one short", `AKIAIOSFODNN7EXAMPL`, map[DataClass]uint64{}},
		{"github token", `token ghp_` + strings.Repeat("a1B2", 9), map[DataClass]uint64{DataClassGitHubToken: 1}},
		{"github fine-grained", `github_pat_` + strings.Repeat("A1b_", 21), map[DataClass]uint64{DataClassGitHubToken: 1}},
		{"github prefix only", `ghp_short`, map[DataClass]uint64{}},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE", map[DataClass]uint64{DataClassPrivateKey: 1}},
		{"private key, no kind", "-----BEGIN PRIVATE KEY-----", map[DataClass]uint64{DataClassPrivateKey: 1}},
		{"public key", "-----BEGIN PUBLIC KEY-----", map[DataClass]uint64{}},
		{"slack", `xoxb-1234567890-abcdefghij`, map[DataClass]uint64{DataClassSlackToken: 1}},
		{"stripe live", `sk_live_` + strings.Repeat("Ab3", 8), map[DataClass]uint64{DataClassStripeKey: 1}},
		{"stripe test", `sk_test_` + strings.Repeat("Ab3", 8), map[DataClass]uint64{}},
		{"google api key", `key=AIza` + strings.Repeat("Sy_-1", 7), map[DataClass]uint64{DataClassGoogleAPIKey: 1}},
		{"url credential", `postgres://admin:s3cr3t@db.internal:5432/app`, map[DataClass]uint64{DataClassURLCredential: 1}},
		// No secret, but WhyStack's regex reads admin@example.com as an
		// address too.
		{"url user only", `https://admin@example.com/x`, map[DataClass]uint64{DataClassEmail: 1}},
		{"openai", `sk-proj-` + strings.Repeat("x9", 20) + "T3BlbkFJ" + strings.Repeat("Y_", 10), map[DataClass]uint64{DataClassOpenAIKey: 1}},
		{"sk- without the marker", `sk-` + strings.Repeat("x9", 30), map[DataClass]uint64{}},
		{"anthropic", `x-api-key: sk-ant-api03-` + strings.Repeat("Q_w-", 12), map[DataClass]uint64{DataClassAnthropicKey: 1}},
		{"alphanumeric cnpj", fmtCNPJ(genCNPJ(rand.New(rand.NewPCG(1, 2)), true)), map[DataClass]uint64{DataClassCNPJ: 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classifyString(c.in)
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("classify(%q) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}

// The check digits are WhyStack's (br-tax-id.ts): its documented examples,
// and the alphanumeric CNPJ the Receita Federal publishes.
func TestTaxIdsAgreeWithWhyStack(t *testing.T) {
	for _, s := range []string{"52998224725", "11144477735"} {
		if !validCPF([]byte(s)) {
			t.Errorf("CPF %s should be valid", s)
		}
	}
	for _, s := range []string{"11222333000181", "12ABC34501DE35"} {
		if !validCNPJ([]byte(s)) {
			t.Errorf("CNPJ %s should be valid", s)
		}
	}
	for _, s := range []string{"00000000000", "52998224724", "11222333000180", "00000000000000"} {
		if len(s) == 11 && validCPF([]byte(s)) || len(s) == 14 && validCNPJ([]byte(s)) {
			t.Errorf("%s should be invalid", s)
		}
	}
}

func TestClassifyCountsEveryMatchOnce(t *testing.T) {
	in := `{"a":"529.982.247-25","b":"jane@example.com","c":"4111 1111 1111 1111",` +
		`"d":"529.982.247-25","url":"https://u:p@h.example/x","to":"x@y.io"}`
	got := classifyString(in)
	want := map[DataClass]uint64{DataClassCPF: 2, DataClassEmail: 2, DataClassCard: 1, DataClassURLCredential: 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestClassifyLeavesTheBufferAsItWas(t *testing.T) {
	in := []byte("jwt " + genJWT(rand.New(rand.NewPCG(3, 4))) + " cpf 529.982.247-25")
	before := string(in)
	var counts [numDataClasses]uint64
	classifyPlaintext(in, &counts)
	if string(in) != before {
		t.Fatal("classifyPlaintext changed its input")
	}
}

// ─── Recall and precision ──────────────────────────────────────────────────

// planted is one value in each written form, and its class.
type planted struct {
	class DataClass
	text  string
}

func plants(r *rand.Rand) []planted {
	var p []planted
	for range 200 {
		c := genCPF(r)
		p = append(p, planted{DataClassCPF, c}, planted{DataClassCPF, fmtCPF(c)})
		n := genCNPJ(r, false)
		p = append(p, planted{DataClassCNPJ, n}, planted{DataClassCNPJ, fmtCNPJ(n)})
		p = append(p, planted{DataClassCNPJ, fmtCNPJ(genCNPJ(r, true))})
		k := genCard(r)
		p = append(p, planted{DataClassCard, k}, planted{DataClassCard, groupCard(k, " ")}, planted{DataClassCard, groupCard(k, "-")})
		for _, cc := range []string{"DE", "GB", "BR", "FR", "PT"} {
			iban := genIBAN(r, cc)
			if cc == "GB" {
				// A UK IBAN's bank code is letters.
				iban = iban[:4] + "WEST" + iban[8:]
				iban = genIBANWithBBAN(cc, iban[4:])
			}
			p = append(p, planted{DataClassIBAN, iban}, planted{DataClassIBAN, spaceIBAN(iban)})
		}
		ddd := []string{"11", "21", "31", "41", "51", "61", "71", "81", "91"}[r.IntN(9)]
		mob := fmt.Sprintf("9%04d-%04d", r.IntN(10000), r.IntN(10000))
		p = append(p, planted{DataClassPhoneBR, "+55 " + ddd + " " + mob}, planted{DataClassPhoneBR, "(" + ddd + ") " + mob},
			planted{DataClassPhoneBR, ddd + " " + mob})
		p = append(p, planted{DataClassEmail, strings.ToLower(genAlnum(r, 8)) + "@" + strings.ToLower(genAlnum(r, 6)) + ".com"})
		p = append(p, planted{DataClassJWT, genJWT(r)})
		p = append(p, planted{DataClassAWSAccessKey, "AKIA" + strings.ToUpper(genAlnum(r, 16))})
		p = append(p, planted{DataClassGitHubToken, "ghp_" + genAlnum(r, 36)})
		p = append(p, planted{DataClassURLCredential, "redis://default:" + genAlnum(r, 12) + "@cache:6379"})
	}
	return p
}

func genIBANWithBBAN(country, bban string) string {
	rem := 0
	for _, c := range bban + country + "00" {
		if c >= 'A' && c <= 'Z' {
			rem = (rem*100 + int(c-'A') + 10) % 97
		} else {
			rem = (rem*10 + int(c-'0')) % 97
		}
	}
	return fmt.Sprintf("%s%02d%s", country, 98-rem, bban)
}

// Every planted value, in every form, separated as JSON separates fields, is
// counted once and as its class.
func TestClassifyRecall(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	ps := plants(r)
	var sb strings.Builder
	want := map[DataClass]uint64{}
	for i, p := range ps {
		fmt.Fprintf(&sb, `{"k%d":"%s"},`, i, p.text)
		want[p.class]++
	}
	got := classifyString(sb.String())
	for c, n := range want {
		if got[c] != n {
			t.Errorf("%s: %d of %d planted", c, got[c], n)
		}
	}
	for c, n := range got {
		if want[c] == 0 {
			t.Errorf("%s: %d counted, none planted", c, n)
		}
	}
}

// background writes size bytes of traffic shaped like an API's, with no
// value of any class in it: ids, timestamps, hashes, base64, prices, ip
// addresses, URLs, numeric ids of every length from 8 to 19 digits. What a
// classifier counts in it is a false positive.
func background(r *rand.Rand, size int) []byte {
	var sb strings.Builder
	digits := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('0' + r.IntN(10))
		}
		if b[0] == '0' {
			b[0] = '1'
		}
		return string(b)
	}
	hex := func(n int) string {
		const h = "0123456789abcdef"
		b := make([]byte, n)
		for i := range b {
			b[i] = h[r.IntN(16)]
		}
		return string(b)
	}
	for sb.Len() < size {
		switch r.IntN(12) {
		case 0:
			fmt.Fprintf(&sb, `{"id":"%s-%s-%s-%s-%s",`, hex(8), hex(4), hex(4), hex(4), hex(12))
		case 1:
			fmt.Fprintf(&sb, `"ts":%d,"ts_ms":%d,`, 1_700_000_000+r.IntN(100_000_000), 1_700_000_000_000+r.Int64N(100_000_000_000))
		case 2:
			fmt.Fprintf(&sb, `"order":%s,"sku":"%s",`, digits(8+r.IntN(12)), strings.ToUpper(hex(10+r.IntN(8))))
		case 3:
			fmt.Fprintf(&sb, `"sha":"%s","md5":"%s",`, hex(40), strings.ToUpper(hex(32)))
		case 4:
			b := make([]byte, 24+r.IntN(200))
			for i := range b {
				b[i] = byte(r.IntN(256))
			}
			fmt.Fprintf(&sb, `"blob":"%s",`, base64.StdEncoding.EncodeToString(b))
		case 5:
			fmt.Fprintf(&sb, `"price":%d.%02d,"qty":%d,`, r.IntN(100000), r.IntN(100), r.IntN(1000))
		case 6:
			fmt.Fprintf(&sb, `"ip":"%d.%d.%d.%d","port":%d,`, r.IntN(256), r.IntN(256), r.IntN(256), r.IntN(256), r.IntN(65536))
		case 7:
			fmt.Fprintf(&sb, "GET /api/v1/items/%s?page=%d HTTP/1.1\r\nHost: api.example.com\r\n", digits(6+r.IntN(14)), r.IntN(100))
		case 8:
			fmt.Fprintf(&sb, `"date":"2026-%02d-%02dT%02d:%02d:%02d.%03dZ",`, 1+r.IntN(12), 1+r.IntN(28), r.IntN(24), r.IntN(60), r.IntN(60), r.IntN(1000))
		case 9:
			fmt.Fprintf(&sb, `"token":"%s",`, base64.RawURLEncoding.EncodeToString([]byte(hex(30))))
		case 10:
			fmt.Fprintf(&sb, `"code":"%s%s",`, strings.ToUpper(genAlnum(r, 2)), digits(2+r.IntN(30)))
		case 11:
			fmt.Fprintf(&sb, "the quick brown fox %s jumps over %d lazy dogs; ", genAlnum(r, 12), r.IntN(1000))
		}
	}
	return []byte(sb.String()[:size])
}

// TestClassifyPrecision counts what each classifier finds in 16 MB of
// background. A numeric id of 11, 14 or 13 to 19 digits passes a check digit
// or Luhn as often as any random number does, so the tax ids and cards
// count some; every other class must find nothing. The numbers are published
// in CLAUDE.md (#216).
func TestClassifyPrecision(t *testing.T) {
	const mb = 16
	r := rand.New(rand.NewPCG(7, 8))
	var counts [numDataClasses]uint64
	buf := background(r, mb<<20)
	for off := 0; off < len(buf); off += 4095 {
		classifyPlaintext(buf[off:min(off+4095, len(buf))], &counts)
	}
	// A random numeric id of a card's length and a network's prefix passes
	// Luhn one time in ten, and the background's ids are uniform: 30 per MB
	// here. Its "code" fields are two letters and digits, an IBAN's shape.
	bound := map[DataClass]float64{DataClassCPF: 10, DataClassCNPJ: 10, DataClassCard: 40, DataClassIBAN: 1}
	for c := DataClass(1); c < numDataClasses; c++ {
		t.Logf("%-18s %6d in %d MB (%.2f per MB)", c, counts[c], mb, float64(counts[c])/mb)
		if float64(counts[c]) > bound[c]*mb {
			t.Errorf("%s: %d false positives in %d MB, bound %v per MB", c, counts[c], mb, bound[c])
		}
	}
}

// TestClassifyShapedNoise draws random values in each class's own written
// shape and counts how many pass: the rate a value shaped like a CPF, a card
// or an IBAN is counted when it is none. A check digit passes 1 in 100 (two
// digits, mod 11 each, so about 1 in 100), Luhn 1 in 10 of the numbers whose
// prefix and length a network uses, mod 97 1 in 97. A phone has no check:
// its written shape is its evidence, so a random number written as one is
// counted, and that is the rule.
func TestClassifyShapedNoise(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	digits := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('0' + r.IntN(10))
		}
		return string(b)
	}
	const draws = 100_000
	shapes := []struct {
		class  DataClass
		gen    func() string
		lo, hi float64 // the share counted, as the rule implies
	}{
		{DataClassCPF, func() string { return fmtCPF(digits(11)) }, 0.007, 0.013},
		{DataClassCNPJ, func() string { return fmtCNPJ(digits(14)) }, 0.007, 0.013},
		{DataClassCard, func() string { return "4" + digits(15) }, 0.09, 0.11},
		{DataClassCard, func() string { return groupCard(digits(16), " ") }, 0.03, 0.06},
		{DataClassIBAN, func() string { return "DE" + digits(20) }, 0.008, 0.013},
	}
	for _, s := range shapes {
		var counts [numDataClasses]uint64
		for range draws {
			classifyPlaintext([]byte(`"`+s.gen()+`"`), &counts)
		}
		share := float64(counts[s.class]) / draws
		t.Logf("%-6s shape: %.2f%% of random values counted", s.class, 100*share)
		if share < s.lo || share > s.hi {
			t.Errorf("%s: %.4f counted, want %v..%v", s.class, share, s.lo, s.hi)
		}
	}
}

func BenchmarkClassifyPlaintext(b *testing.B) {
	r := rand.New(rand.NewPCG(9, 10))
	buf := background(r, 4095)
	var counts [numDataClasses]uint64
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		classifyPlaintext(buf, &counts)
	}
}

// FuzzClassifyPlaintext: any bytes, no panic, the input untouched, and no
// more matches than a match's shortest form allows.
func FuzzClassifyPlaintext(f *testing.F) {
	for _, s := range []string{
		"529.982.247-25", "11.222.333/0001-81", "12.ABC.345/01DE-35", "a@b.co", "4111 1111 1111 1111",
		"GB82 WEST 1234 5698 7654 32", "+55 (11) 98765-4321", "eyJhbGciOi.eyJ.x", "AKIA", "ghp_",
		"-----BEGIN ", "xoxb-", "sk_live_", "AIza", "x://a:b@", "sk-ant-", "sk-" + "T3BlbkFJ", "@@@::://",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		before := string(b)
		var counts [numDataClasses]uint64
		classifyPlaintext(b, &counts)
		if string(b) != before {
			t.Fatal("input changed")
		}
		var total uint64
		for _, n := range counts {
			total += n
		}
		if total > uint64(len(b))/4+1 {
			t.Fatalf("%d matches in %d bytes", total, len(b))
		}
	})
}
