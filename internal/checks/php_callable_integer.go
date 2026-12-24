package checks

import (
	"math"
	"strconv"
	"strings"
)

// PHP promotes overflowing integers to floats. Stop folding at that point:
// wrapping a machine integer can manufacture a different function name.
func phpCodeArithmetic(a, b int64, op byte) (int64, bool) {
	switch op {
	case '+':
		if b > 0 && a > math.MaxInt64-b || b < 0 && a < math.MinInt64-b {
			return 0, false
		}
		return a + b, true
	case '-':
		if b < 0 && a > math.MaxInt64+b || b > 0 && a < math.MinInt64+b {
			return 0, false
		}
		return a - b, true
	case '*':
		if a == math.MinInt64 && b == -1 {
			return 0, false
		}
		return a * b, b == 0 || a*b/b == a
	case '/':
		if b == 0 || a == math.MinInt64 && b == -1 || a%b != 0 {
			return 0, false
		}
		return a / b, true
	case '%':
		if b == 0 {
			return 0, false
		}
		return a % b, true
	case '^':
		return a ^ b, true
	case '&':
		return a & b, true
	case '|':
		return a | b, true
	}
	return 0, false
}

func (p *phpIndirectScan) codeInteger(at, depth, minPrec int) (int64, int, bool) {
	at = skipPHPWhitespace(p.code, at)
	if at >= len(p.code) || depth >= maxPHPNameParens {
		return 0, at, false
	}
	var n int64
	var ok bool
	switch c := p.code[at]; c {
	case '(':
		n, at, ok = p.codeInteger(at+1, depth+1, 0)
		if !ok || at >= len(p.code) || p.code[at] != ')' {
			return 0, at, false
		}
		at++
	case '+', '-', '~':
		n, at, ok = p.codeInteger(at+1, depth+1, 6)
		if !ok || c == '-' && n == math.MinInt64 {
			return 0, at, false
		}
		switch c {
		case '-':
			n = -n
		case '~':
			n = ^n
		}
	default:
		var token string
		base := 0
		if isPHPQuote(c) || c == '$' {
			v, end, known := p.operand(at, depth)
			token, at, ok = v.text, end, known
			if !ok {
				return 0, at, false
			}
			token, base = strings.TrimSpace(token), 10
		} else {
			start := at
			for at < len(p.code) && isPHPIdentifierPart(p.code[at]) {
				at++
			}
			token = p.code[start:at]
		}
		var err error
		n, err = strconv.ParseInt(token, base, 64)
		if err != nil {
			return 0, at, false
		}
	}
	for {
		at = skipPHPWhitespace(p.code, at)
		if at >= len(p.code) {
			return n, at, true
		}
		op := p.code[at]
		prec := 0
		switch op {
		case '|':
			prec = 1
		case '^':
			prec = 2
		case '&':
			prec = 3
		case '+', '-':
			prec = 4
		case '*', '/', '%':
			prec = 5
		}
		if prec == 0 || prec < minPrec {
			return n, at, true
		}
		right, end, valid := p.codeInteger(at+1, depth+1, prec+1)
		if !valid {
			return 0, end, false
		}
		n, ok = phpCodeArithmetic(n, right, op)
		if !ok {
			return 0, end, false
		}
		at = end
	}
}
