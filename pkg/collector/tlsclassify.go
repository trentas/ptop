package collector

import "encoding/base64"

// What --tls-classify counts in a target's TLS plaintext (#216), and how.
// Build-tag-free: the rules are tested on any OS.
//
// Nothing here keeps a byte of what it reads. A match is counted where it is
// found, by class, and the scan moves past it: no matched text is copied,
// returned or stored, so nothing downstream can emit one.

// DataClass is what a match is. Its values are on the wire (DataClass in
// event.proto): keep them in step.
type DataClass uint8

const (
	DataClassUnspecified DataClass = iota
	// Personal data.
	DataClassCPF     // Brazil's individual tax id, its check digits valid
	DataClassCNPJ    // Brazil's company tax id, numeric or alphanumeric, its check digits valid
	DataClassEmail   //
	DataClassCard    // a payment card number: a network's prefix and length, Luhn valid
	DataClassIBAN    // a country's length, mod 97 valid
	DataClassPhoneBR // a Brazilian number with its area code, written as one
	// Secrets.
	DataClassJWT          // a signed JWT whose header decodes
	DataClassAWSAccessKey // an access key id: AKIA (long-term) or ASIA (temporary)
	DataClassGitHubToken  // ghp_, gho_, ghu_, ghs_, ghr_, github_pat_
	DataClassPrivateKey   // a PEM private key's header
	DataClassSlackToken   // xoxb-, xoxp-, xoxa-, xoxr-, xoxs-
	DataClassStripeKey    // a live secret or restricted key
	DataClassGoogleAPIKey // AIza…
	DataClassURLCredential
	DataClassOpenAIKey    // sk-…, carrying OpenAI's marker
	DataClassAnthropicKey // sk-ant-…
	numDataClasses
)

// TLSClassifiersVersion names the rules below. A rule moves only by a commit
// that says why, and that commit raises it: two counts compare only under one
// version.
const TLSClassifiersVersion = 1

var dataClassNames = [numDataClasses]string{
	DataClassUnspecified:   "unspecified",
	DataClassCPF:           "cpf",
	DataClassCNPJ:          "cnpj",
	DataClassEmail:         "email",
	DataClassCard:          "card",
	DataClassIBAN:          "iban",
	DataClassPhoneBR:       "phone_br",
	DataClassJWT:           "jwt",
	DataClassAWSAccessKey:  "aws_access_key",
	DataClassGitHubToken:   "github_token",
	DataClassPrivateKey:    "private_key",
	DataClassSlackToken:    "slack_token",
	DataClassStripeKey:     "stripe_key",
	DataClassGoogleAPIKey:  "google_api_key",
	DataClassURLCredential: "url_credential",
	DataClassOpenAIKey:     "openai_api_key",
	DataClassAnthropicKey:  "anthropic_api_key",
}

func (c DataClass) String() string {
	if c < numDataClasses {
		return dataClassNames[c]
	}
	return "unknown"
}

// MarshalText names the class in a JSON export.
func (c DataClass) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// Secret reports whether the class is a credential rather than personal data.
func (c DataClass) Secret() bool { return c >= DataClassJWT && c < numDataClasses }

// classifyPlaintext counts what b holds, by class, into counts.
//
// One pass, left to right. A match is tried only where a token begins (the
// byte before is no word byte), as a regexp's \b would, and a match never
// overlaps another: the scan resumes past it. A token that matches nothing
// is skipped whole. Email and a URL's credentials are found from their '@'
// and "://", and may not reach back into an earlier match.
func classifyPlaintext(b []byte, counts *[numDataClasses]uint64) {
	n := len(b)
	done := 0 // b[:done] is part of a match
	for i := 0; i < n; {
		c := b[i]
		switch {
		case c == '@':
			if end, ok := matchEmail(b, i, done); ok {
				counts[DataClassEmail]++
				i, done = end, end
				continue
			}
			i++
		case c == ':':
			if end, ok := matchURLCredential(b, i, done); ok {
				counts[DataClassURLCredential]++
				i, done = end, end
				continue
			}
			i++
		case c == '+' || c == '(':
			if atBoundary(b, i) {
				if end, ok := matchPhone(b, i); ok {
					counts[DataClassPhoneBR]++
					i, done = end, end
					continue
				}
			}
			i++
		case c == '-':
			if end, ok := matchPrivateKey(b, i); ok {
				counts[DataClassPrivateKey]++
				i, done = end, end
				continue
			}
			i++
		case isWordByte(c):
			if atBoundary(b, i) {
				if end, cls := matchToken(b, i); cls != DataClassUnspecified {
					counts[cls]++
					i, done = end, end
					continue
				}
			}
			i = runEnd(b, i, isWordByte)
		default:
			i++
		}
	}
}

// matchToken tries every class that begins with a word byte at i.
func matchToken(b []byte, i int) (int, DataClass) {
	c := b[i]
	if isDigitByte(c) {
		return matchNumeric(b, i)
	}
	switch c {
	case 'e':
		if end, ok := matchJWT(b, i); ok {
			return end, DataClassJWT
		}
	case 'A':
		if end, ok := matchAWSKey(b, i); ok {
			return end, DataClassAWSAccessKey
		}
		if end, ok := matchFixedRun(b, i, "AIza", isB64URLByte, 35, 35); ok {
			return end, DataClassGoogleAPIKey
		}
	case 'g':
		if end, ok := matchGitHub(b, i); ok {
			return end, DataClassGitHubToken
		}
	case 'x':
		if end, ok := matchSlack(b, i); ok {
			return end, DataClassSlackToken
		}
	case 's', 'r':
		if end, ok := matchStripe(b, i); ok {
			return end, DataClassStripeKey
		}
		if c == 's' {
			if end, ok := matchFixedRun(b, i, "sk-ant-", isB64URLByte, 32, 0); ok {
				return end, DataClassAnthropicKey
			}
			if end, ok := matchOpenAI(b, i); ok {
				return end, DataClassOpenAIKey
			}
		}
	}
	if isUpperByte(c) {
		if end, ok := matchIBAN(b, i); ok {
			return end, DataClassIBAN
		}
	}
	if end, ok := matchCNPJAlnum(b, i); ok {
		return end, DataClassCNPJ
	}
	return 0, DataClassUnspecified
}

// matchNumeric tries the classes that begin with a digit, in the order
// WhyStack's scrubber applies them: the tax ids first, since eleven bare
// digits are a CPF or a phone and a CPF read as a phone is the worse label.
func matchNumeric(b []byte, i int) (int, DataClass) {
	var d [14]byte
	if end, ok := readShape(b, i, cpfShape, d[:11]); ok && validCPF(d[:11]) {
		return end, DataClassCPF
	}
	if end, ok := readShape(b, i, cnpjShape, d[:14]); ok && validCNPJ(d[:14]) {
		return end, DataClassCNPJ
	}
	if end, ok := matchCNPJAlnum(b, i); ok {
		return end, DataClassCNPJ
	}
	if end, ok := matchPhone(b, i); ok {
		return end, DataClassPhoneBR
	}
	if end, ok := matchCard(b, i); ok {
		return end, DataClassCard
	}
	return 0, DataClassUnspecified
}

// ─── Tax ids ───────────────────────────────────────────────────────────────

// A shape is digit groups, each but the last followed by a separator that may
// be left out: WhyStack's scrubber's \d{3}\.?\d{3}\.?\d{3}-?\d{2}.
type shape struct {
	groups []int
	seps   []byte
}

var (
	cpfShape  = shape{groups: []int{3, 3, 3, 2}, seps: []byte{'.', '.', '-'}}
	cnpjShape = shape{groups: []int{2, 3, 3, 4, 2}, seps: []byte{'.', '.', '/', '-'}}
)

// readShape reads s's digits at i into out, and says where the match ends.
// It must end at a token's end.
func readShape(b []byte, i int, s shape, out []byte) (int, bool) {
	j, k := i, 0
	for g, size := range s.groups {
		if g > 0 && j < len(b) && b[j] == s.seps[g-1] {
			j++
		}
		for range size {
			if j >= len(b) || !isDigitByte(b[j]) {
				return 0, false
			}
			out[k] = b[j]
			j, k = j+1, k+1
		}
	}
	return j, atTokenEnd(b, j)
}

// validCPF is WhyStack's isValidCpf (apps/control-plane/lib/billing/
// br-tax-id.ts): the two check digits, and no number of one repeated digit.
func validCPF(d []byte) bool {
	if allSame(d) {
		return false
	}
	return cpfDigit(d, 9) == int(d[9]-'0') && cpfDigit(d, 10) == int(d[10]-'0')
}

func cpfDigit(d []byte, length int) int {
	sum := 0
	for i := range length {
		sum += int(d[i]-'0') * (length + 1 - i)
	}
	rest := (sum * 10) % 11
	if rest == 10 {
		return 0
	}
	return rest
}

var (
	cnpjFirstWeights  = [12]int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	cnpjSecondWeights = [13]int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
)

// validCNPJ is WhyStack's isValidCnpj: twelve characters, digits or letters
// (the alphanumeric CNPJ issued since July 2026), then two check digits. A
// character is worth its ASCII code less 48, so a digit is its own value and
// a letter 17 to 42. d holds uppercase letters.
func validCNPJ(d []byte) bool {
	if len(d) != 14 || allSame(d) || !isDigitByte(d[12]) || !isDigitByte(d[13]) {
		return false
	}
	var v [14]int
	for i, c := range d {
		v[i] = int(c) - 48
	}
	return cnpjDigit(v[:], cnpjFirstWeights[:]) == v[12] && cnpjDigit(v[:], cnpjSecondWeights[:]) == v[13]
}

func cnpjDigit(v []int, w []int) int {
	sum := 0
	for i, x := range w {
		sum += v[i] * x
	}
	rest := sum % 11
	if rest < 2 {
		return 0
	}
	return 11 - rest
}

// matchCNPJAlnum reads an alphanumeric CNPJ, written formatted only:
// XX.XXX.XXX/XXXX-DD with at least one letter. Bare, one uppercase token of
// fourteen in a hundred would pass its check digits; the punctuation is what
// says it is a CNPJ. An all-digit one is matchNumeric's.
func matchCNPJAlnum(b []byte, i int) (int, bool) {
	var d [14]byte
	j, k, letter := i, 0, false
	for g, size := range [4]int{2, 3, 3, 4} {
		if g > 0 {
			if j >= len(b) || b[j] != "../"[g-1] {
				return 0, false
			}
			j++
		}
		for range size {
			if j >= len(b) {
				return 0, false
			}
			c := b[j]
			switch {
			case isDigitByte(c):
			case isUpperByte(c):
				letter = true
			case c >= 'a' && c <= 'z':
				c -= 'a' - 'A'
				letter = true
			default:
				return 0, false
			}
			d[k] = c
			j, k = j+1, k+1
		}
	}
	if !letter || j+3 > len(b) || b[j] != '-' || !isDigitByte(b[j+1]) || !isDigitByte(b[j+2]) {
		return 0, false
	}
	d[12], d[13] = b[j+1], b[j+2]
	j += 3
	return j, atTokenEnd(b, j) && validCNPJ(d[:])
}

// ─── Cards ─────────────────────────────────────────────────────────────────

// matchCard reads 13 to 19 digits, which a single space or dash may separate,
// with a network's prefix and length, and Luhn valid. Luhn alone passes one
// digit string in ten: a millisecond timestamp is 13 digits, and begins with
// a 1, which no network does.
//
// A run of more digits than a card has may still end in one at a group's
// edge ("4111 1111 1111 1111 2 units"), so every group edge that leaves 13 to
// 19 digits is tried, longest first.
func matchCard(b []byte, i int) (int, bool) {
	var d [19]byte
	var edges [19]int // where the digits up to each group's end stop, by count
	n, j := 0, i
	for j < len(b) {
		c := b[j]
		if isDigitByte(c) {
			if n == len(d) {
				break // longer than a card: only a group's edge can end one
			}
			d[n] = c
			n, j = n+1, j+1
			edges[n-1] = j
			continue
		}
		if (c == ' ' || c == '-') && j+1 < len(b) && isDigitByte(b[j+1]) && n > 0 {
			j++
			continue
		}
		break
	}
	for k := n; k >= 13; k-- {
		end := edges[k-1]
		// The whole run, or a group's end, where a separator follows.
		if k != n && !(end < len(b) && (b[end] == ' ' || b[end] == '-')) {
			continue
		}
		if k == n && !atTokenEnd(b, end) {
			continue
		}
		if cardNetwork(d[:k]) && luhn(d[:k]) {
			return end, true
		}
	}
	return 0, false
}

// cardNetwork is a network's prefix and length: Visa, Mastercard, Amex,
// Diners, JCB, and the 5 and 6 ranges of Maestro, Elo, Hipercard, Discover
// and UnionPay.
func cardNetwork(d []byte) bool {
	n := len(d)
	p2 := int(d[0]-'0')*10 + int(d[1]-'0')
	p4 := p2*100 + int(d[2]-'0')*10 + int(d[3]-'0')
	switch {
	case d[0] == '4':
		return n == 13 || n == 16 || n == 19
	case p2 == 34 || p2 == 37:
		return n == 15
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720:
		return n == 16
	case p4 >= 3528 && p4 <= 3589:
		return n >= 16
	case p2 == 36, p2 == 30 && d[2] <= '5', p2 == 38, p2 == 39:
		return n >= 14
	case p2 == 50, p2 >= 56 && p2 <= 69:
		return n >= 16
	}
	return false
}

func luhn(d []byte) bool {
	sum, double := 0, false
	for k := len(d) - 1; k >= 0; k-- {
		v := int(d[k] - '0')
		if double {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
		double = !double
	}
	return sum%10 == 0
}

// ─── IBAN ──────────────────────────────────────────────────────────────────

// ibanLengths is each country's IBAN length, from the SWIFT registry.
var ibanLengths = map[[2]byte]int{
	{'A', 'D'}: 24, {'A', 'E'}: 23, {'A', 'L'}: 28, {'A', 'T'}: 20, {'A', 'Z'}: 28,
	{'B', 'A'}: 20, {'B', 'E'}: 16, {'B', 'G'}: 22, {'B', 'H'}: 22, {'B', 'R'}: 29,
	{'B', 'Y'}: 28, {'C', 'H'}: 21, {'C', 'R'}: 22, {'C', 'Y'}: 28, {'C', 'Z'}: 24,
	{'D', 'E'}: 22, {'D', 'K'}: 18, {'D', 'O'}: 28, {'E', 'E'}: 20, {'E', 'G'}: 29,
	{'E', 'S'}: 24, {'F', 'I'}: 18, {'F', 'O'}: 18, {'F', 'R'}: 27, {'G', 'B'}: 22,
	{'G', 'E'}: 22, {'G', 'I'}: 23, {'G', 'L'}: 18, {'G', 'R'}: 27, {'G', 'T'}: 28,
	{'H', 'R'}: 21, {'H', 'U'}: 28, {'I', 'E'}: 22, {'I', 'L'}: 23, {'I', 'Q'}: 23,
	{'I', 'S'}: 26, {'I', 'T'}: 27, {'J', 'O'}: 30, {'K', 'W'}: 30, {'K', 'Z'}: 20,
	{'L', 'B'}: 28, {'L', 'C'}: 32, {'L', 'I'}: 21, {'L', 'T'}: 20, {'L', 'U'}: 20,
	{'L', 'V'}: 21, {'M', 'C'}: 27, {'M', 'D'}: 24, {'M', 'E'}: 22, {'M', 'K'}: 19,
	{'M', 'R'}: 27, {'M', 'T'}: 31, {'M', 'U'}: 30, {'N', 'L'}: 18, {'N', 'O'}: 15,
	{'P', 'K'}: 24, {'P', 'L'}: 28, {'P', 'S'}: 29, {'P', 'T'}: 25, {'Q', 'A'}: 29,
	{'R', 'O'}: 24, {'R', 'S'}: 22, {'S', 'A'}: 24, {'S', 'C'}: 31, {'S', 'E'}: 24,
	{'S', 'I'}: 19, {'S', 'K'}: 24, {'S', 'M'}: 27, {'S', 'T'}: 25, {'S', 'V'}: 28,
	{'T', 'L'}: 23, {'T', 'N'}: 24, {'T', 'R'}: 26, {'U', 'A'}: 29, {'V', 'A'}: 22,
	{'V', 'G'}: 24, {'X', 'K'}: 20,
}

// matchIBAN reads an IBAN, compact or in groups of four a space apart: its
// country's length, and mod 97 of the rearranged number 1.
func matchIBAN(b []byte, i int) (int, bool) {
	if i+4 > len(b) || !isUpperByte(b[i+1]) || !isDigitByte(b[i+2]) || !isDigitByte(b[i+3]) {
		return 0, false
	}
	want, ok := ibanLengths[[2]byte{b[i], b[i+1]}]
	if !ok {
		return 0, false
	}
	var s [34]byte
	n, j := 0, i
	spaced := i+4 < len(b) && b[i+4] == ' '
	inGroup := 0
	for j < len(b) && n < len(s) {
		c := b[j]
		if isDigitByte(c) || isUpperByte(c) {
			if spaced && inGroup == 4 {
				break
			}
			s[n] = c
			n, j, inGroup = n+1, j+1, inGroup+1
			continue
		}
		if spaced && c == ' ' && inGroup == 4 && j+1 < len(b) && (isDigitByte(b[j+1]) || isUpperByte(b[j+1])) {
			j, inGroup = j+1, 0
			continue
		}
		break
	}
	if n != want || !atTokenEnd(b, j) {
		return 0, false
	}
	// Move the first four to the end, letters to 10..35, mod 97 on the fly.
	rem := 0
	for k := range n {
		c := s[(k+4)%n]
		if isDigitByte(c) {
			rem = (rem*10 + int(c-'0')) % 97
		} else {
			rem = (rem*100 + int(c-'A') + 10) % 97
		}
	}
	return j, rem == 1
}

// ─── Phones ────────────────────────────────────────────────────────────────

// brAreaCodes are Anatel's area codes (DDD).
var brAreaCodes = func() (a [100]bool) {
	for _, r := range [][2]int{{11, 19}, {21, 22}, {24, 24}, {27, 28}, {31, 35}, {37, 38},
		{41, 49}, {51, 51}, {53, 55}, {61, 69}, {71, 71}, {73, 75}, {77, 77}, {79, 79},
		{81, 89}, {91, 99}} {
		for c := r[0]; c <= r[1]; c++ {
			a[c] = true
		}
	}
	return a
}()

// matchPhone reads a Brazilian number written as one: an area code, then a
// mobile number (9 and eight digits) or a landline (2 to 5 and seven). Only
// a number written with a mark of a phone counts: +55, the area code in
// parentheses, or a separator after it and a dash inside the number. Eleven
// bare digits are a CPF's shape too, and one random number in fourteen
// passes this one.
func matchPhone(b []byte, i int) (int, bool) {
	n, j, marked := len(b), i, false
	if b[j] == '+' {
		if j+3 > n || b[j+1] != '5' || b[j+2] != '5' {
			return 0, false
		}
		j, marked = j+3, true
		if j < n && (b[j] == ' ' || b[j] == '-') {
			j++
		}
	}
	paren := j < n && b[j] == '('
	if paren {
		j++
	}
	if j+2 > n || !isDigitByte(b[j]) || !isDigitByte(b[j+1]) {
		return 0, false
	}
	if !brAreaCodes[int(b[j]-'0')*10+int(b[j+1]-'0')] {
		return 0, false
	}
	j += 2
	if paren {
		if j >= n || b[j] != ')' {
			return 0, false
		}
		j, marked = j+1, true
	}
	sep := j < n && (b[j] == ' ' || b[j] == '-')
	if sep {
		j++
	}
	if j >= n {
		return 0, false
	}
	head := 4
	switch {
	case b[j] == '9':
		head = 5
	case b[j] >= '2' && b[j] <= '5':
	default:
		return 0, false
	}
	if j+head > n || !allDigits(b[j:j+head]) {
		return 0, false
	}
	j += head
	dash := j < n && (b[j] == '-' || b[j] == ' ')
	if dash {
		dash = b[j] == '-'
		j++
	}
	if j+4 > n || !allDigits(b[j:j+4]) {
		return 0, false
	}
	j += 4
	if !marked && !(sep && dash) {
		return 0, false
	}
	return j, atTokenEnd(b, j)
}

// ─── Email and URL credentials ─────────────────────────────────────────────

func isEmailLocalByte(c byte) bool {
	return isAlnumByte(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

func isDomainByte(c byte) bool { return isAlnumByte(c) || c == '.' || c == '-' }

// matchEmail reads an address around the '@' at at: WhyStack's
// \b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b. The local part may not
// reach into an earlier match (done).
func matchEmail(b []byte, at, done int) (int, bool) {
	s := at
	for s > done && at-s < 256 && isEmailLocalByte(b[s-1]) {
		s--
	}
	for s < at && !isWordByte(b[s]) { // \b: the local part starts at a word byte
		s++
	}
	if s == at || (s > 0 && isWordByte(b[s-1])) {
		return 0, false
	}
	d := at + 1
	for d < len(b) && d-at <= 253 && isDomainByte(b[d]) {
		d++
	}
	// The longest prefix of the domain that ends in a dot and two letters or
	// more, at a word's end.
	for e := d; e > at+3; e-- {
		if !isLetterByte(b[e-1]) || (e < len(b) && isWordByte(b[e])) {
			continue
		}
		k := e - 1
		for k > at && isLetterByte(b[k]) {
			k--
		}
		if b[k] == '.' && e-k-1 >= 2 && k > at+1 {
			return e, true
		}
	}
	return 0, false
}

// matchURLCredential reads scheme://user:password@ around the "://" at
// colon: WhyStack's \b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@. A URL with a
// user and no password carries no secret.
func matchURLCredential(b []byte, colon, done int) (int, bool) {
	if colon+3 > len(b) || b[colon+1] != '/' || b[colon+2] != '/' {
		return 0, false
	}
	s := colon
	for s > done && colon-s < 32 && (isAlnumByte(b[s-1]) || b[s-1] == '+' || b[s-1] == '.' || b[s-1] == '-') {
		s--
	}
	for s < colon && !isLetterByte(b[s]) {
		s++
	}
	if s == colon || (s > 0 && isWordByte(b[s-1])) {
		return 0, false
	}
	j := colon + 3
	user := j
	for j < len(b) && j-user < 256 && !isSpaceByte(b[j]) && b[j] != '/' && b[j] != ':' && b[j] != '@' {
		j++
	}
	if j == user || j >= len(b) || b[j] != ':' {
		return 0, false
	}
	j++
	pass := j
	for j < len(b) && j-pass < 256 && !isSpaceByte(b[j]) && b[j] != '/' && b[j] != '@' {
		j++
	}
	if j == pass || j >= len(b) || b[j] != '@' {
		return 0, false
	}
	return j + 1, true
}

// ─── Secrets ───────────────────────────────────────────────────────────────

// matchFixedRun reads prefix, then a run of class bytes at least min long
// (at most max, unless max is 0), at a token's end.
func matchFixedRun(b []byte, i int, prefix string, class func(byte) bool, min, max int) (int, bool) {
	if !hasPrefixAt(b, i, prefix) {
		return 0, false
	}
	return runAfter(b, i+len(prefix), class, min, max)
}

// runAfter is matchFixedRun past a prefix the caller has checked.
func runAfter(b []byte, j int, class func(byte) bool, min, max int) (int, bool) {
	end := runEnd(b, j, class)
	if end-j < min || (max > 0 && end-j > max) {
		return 0, false
	}
	return end, atTokenEnd(b, end)
}

func matchAWSKey(b []byte, i int) (int, bool) {
	if !hasPrefixAt(b, i, "AKIA") && !hasPrefixAt(b, i, "ASIA") {
		return 0, false
	}
	return runAfter(b, i+4, isUpperDigitByte, 16, 16)
}

func matchGitHub(b []byte, i int) (int, bool) {
	if end, ok := matchFixedRun(b, i, "github_pat_", isWordByte, 50, 0); ok {
		return end, true
	}
	if i+4 > len(b) || b[i+1] != 'h' || b[i+3] != '_' {
		return 0, false
	}
	switch b[i+2] {
	case 'p', 'o', 'u', 's', 'r':
		return runAfter(b, i+4, isAlnumByte, 36, 0)
	}
	return 0, false
}

func matchSlack(b []byte, i int) (int, bool) {
	if i+5 > len(b) || !hasPrefixAt(b, i, "xox") || b[i+4] != '-' {
		return 0, false
	}
	switch b[i+3] {
	case 'b', 'a', 'p', 'r', 's':
		return runAfter(b, i+5, isSlackByte, 10, 0)
	}
	return 0, false
}

func matchStripe(b []byte, i int) (int, bool) {
	for _, p := range [...]string{"sk_live_", "rk_live_"} {
		if end, ok := matchFixedRun(b, i, p, isAlnumByte, 24, 0); ok {
			return end, true
		}
	}
	return 0, false
}

// matchOpenAI reads an sk- key that carries "T3BlbkFJ", base64 of "OpenAI",
// which OpenAI's keys have held in the middle since the first ones. A bare
// sk- token without it is anyone's.
func matchOpenAI(b []byte, i int) (int, bool) {
	if !hasPrefixAt(b, i, "sk-") || hasPrefixAt(b, i, "sk-ant-") {
		return 0, false
	}
	end := runEnd(b, i+3, isB64URLByte)
	if end-i < 40 || !atTokenEnd(b, end) || !containsAt(b[i:end], "T3BlbkFJ") {
		return 0, false
	}
	return end, true
}

// matchJWT reads header.payload.signature, base64url each, the first two
// JSON objects ("eyJ" is base64 of `{"`). The header must decode and name
// its algorithm.
func matchJWT(b []byte, i int) (int, bool) {
	if !hasPrefixAt(b, i, "eyJ") {
		return 0, false
	}
	h := runEnd(b, i, isB64URLByte)
	if h-i < 10 || h-i > 1024 || h >= len(b) || b[h] != '.' || !hasPrefixAt(b, h+1, "eyJ") {
		return 0, false
	}
	p := runEnd(b, h+1, isB64URLByte)
	if p >= len(b) || b[p] != '.' {
		return 0, false
	}
	end := runEnd(b, p+1, isB64URLByte)
	if !atTokenEnd(b, end) || end < len(b) && b[end] == '.' {
		return 0, false
	}
	var hdr [768]byte
	m, err := base64.RawURLEncoding.Decode(hdr[:], b[i:h])
	if err != nil || m < 2 || hdr[0] != '{' || !containsAt(hdr[:m], `"alg"`) {
		return 0, false
	}
	clear(hdr[:m])
	return end, true
}

// matchPrivateKey reads a PEM private key's header: -----BEGIN … PRIVATE
// KEY-----, any kind (RSA, EC, DSA, OPENSSH, ENCRYPTED or none).
func matchPrivateKey(b []byte, i int) (int, bool) {
	if !hasPrefixAt(b, i, "-----BEGIN ") {
		return 0, false
	}
	j := i + len("-----BEGIN ")
	k := j
	for k < len(b) && k-j < 32 && (isUpperByte(b[k]) || b[k] == ' ') {
		k++
	}
	// The kind, if any, ends in a space before "PRIVATE KEY-----".
	for s := j; s <= k; s++ {
		if (s == j || b[s-1] == ' ') && hasPrefixAt(b, s, "PRIVATE KEY-----") {
			return s + len("PRIVATE KEY-----"), true
		}
	}
	return 0, false
}

// ─── Bytes ─────────────────────────────────────────────────────────────────

func isDigitByte(c byte) bool      { return c >= '0' && c <= '9' }
func isUpperByte(c byte) bool      { return c >= 'A' && c <= 'Z' }
func isLetterByte(c byte) bool     { return c|0x20 >= 'a' && c|0x20 <= 'z' }
func isAlnumByte(c byte) bool      { return isDigitByte(c) || isLetterByte(c) }
func isUpperDigitByte(c byte) bool { return isDigitByte(c) || isUpperByte(c) }
func isWordByte(c byte) bool       { return isAlnumByte(c) || c == '_' }
func isB64URLByte(c byte) bool     { return isWordByte(c) || c == '-' }
func isSlackByte(c byte) bool      { return isAlnumByte(c) || c == '-' }
func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}
func atBoundary(b []byte, i int) bool { return i == 0 || !isWordByte(b[i-1]) }

// atTokenEnd is \b after a match that ends with a word byte: nothing of the
// same token follows.
func atTokenEnd(b []byte, j int) bool { return j >= len(b) || !isWordByte(b[j]) }

func runEnd(b []byte, i int, class func(byte) bool) int {
	for i < len(b) && class(b[i]) {
		i++
	}
	return i
}

func allDigits(b []byte) bool {
	for _, c := range b {
		if !isDigitByte(c) {
			return false
		}
	}
	return true
}

func allSame(b []byte) bool {
	for _, c := range b {
		if c != b[0] {
			return false
		}
	}
	return true
}

func hasPrefixAt(b []byte, i int, p string) bool {
	return i+len(p) <= len(b) && string(b[i:i+len(p)]) == p
}

func containsAt(b []byte, p string) bool {
	for i := 0; i+len(p) <= len(b); i++ {
		if string(b[i:i+len(p)]) == p {
			return true
		}
	}
	return false
}
