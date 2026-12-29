// Package cwe reads Common Weakness Enumeration identifiers.
package cwe

import (
	"regexp"
	"slices"
	"strconv"
)

var identifier = regexp.MustCompile(`(?i)^\s*(?:cwe[-_ ]?)?0*([1-9]\d*)\b`)

// resourceExhaustion holds the weaknesses whose exploit makes the target
// unavailable.
var resourceExhaustion = []int{400, 770, 771, 1333}

// Parse returns the number in an identifier such as "CWE-89" or "89".
func Parse(text string) (id int, ok bool) {
	match := identifier.FindStringSubmatch(text)
	if match == nil {
		return 0, false
	}
	id, err := strconv.Atoi(match[1])
	return id, err == nil
}

// ExhaustsResources reports whether an exploit of the weakness id shows itself
// as lost availability.
func ExhaustsResources(id int) bool { return slices.Contains(resourceExhaustion, id) }
