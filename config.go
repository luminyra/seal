package seal

import "errors"

var (
	errRequired = errors.New("required")
	errNegative = errors.New("must not be negative")
)

// fieldError is an error about one setting of a configuration struct.
// github.com/luminyra/conf reports each as a FieldError of its own, with
// Field set to the key.
type fieldError struct {
	field string
	err   error
}

func (e fieldError) Error() string { return e.field + ": " + e.err.Error() }

// Field returns the key of the setting.
func (e fieldError) Field() string { return e.field }

func (e fieldError) Unwrap() error { return e.err }
