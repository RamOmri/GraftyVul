// Package pointer converts between values and optional values.
package pointer

// Deref returns the value that p points to, or the zero value when p is nil.
func Deref[T any](p *T) T {
	if p == nil {
		return *new(T)
	}
	return *p
}

// PtrIfNotZero returns a pointer to value, or nil when value is the zero value.
func PtrIfNotZero[T comparable](value T) *T {
	if value == *new(T) {
		return nil
	}
	return &value
}
