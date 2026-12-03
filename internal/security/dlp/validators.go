package dlp

import "strings"

// ValidateByFlag runs an optional mathematical checksum validator based on flag code.
func ValidateByFlag(flagCode, raw string) bool {
	digits := extractDigits(raw)
	switch flagCode {
	case "FIN_CARD":
		// Exclude 20-digit Russian bank settlement accounts.
		if len(digits) == 20 {
			return false
		}
		return ValidateLuhn(digits)
	case "PII_INN":
		return ValidateINN(digits)
	case "PII_SNILS":
		return ValidateSNILS(digits)
	default:
		return true
	}
}

// ValidateLuhn verifies a card number with the standard Luhn mod-10 algorithm.
func ValidateLuhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// ValidateINN verifies 10-digit (legal entity) or 12-digit (individual) Russian INN checksums.
func ValidateINN(digits string) bool {
	switch len(digits) {
	case 10:
		w := []int{2, 4, 10, 3, 5, 9, 4, 6, 8}
		return innCheckDigit(digits[:9], w) == int(digits[9]-'0')
	case 12:
		w1 := []int{7, 2, 4, 10, 3, 5, 9, 4, 6, 8}
		w2 := []int{3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8}
		c1 := innCheckDigit(digits[:10], w1)
		c2 := innCheckDigit(digits[:11], w2)
		return c1 == int(digits[10]-'0') && c2 == int(digits[11]-'0')
	default:
		return false
	}
}

func innCheckDigit(prefix string, weights []int) int {
	sum := 0
	for i, w := range weights {
		sum += int(prefix[i]-'0') * w
	}
	return (sum % 11) % 10
}

// ValidateSNILS verifies an 11-digit Russian SNILS checksum.
func ValidateSNILS(digits string) bool {
	if len(digits) != 11 {
		return false
	}
	num := digits[:9]
	if num <= "001001998" {
		return true
	}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(num[i]-'0') * (9 - i)
	}
	check := sum % 101
	if check == 100 {
		check = 0
	}
	expected := int(digits[9]-'0')*10 + int(digits[10]-'0')
	return check == expected
}

func extractDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
