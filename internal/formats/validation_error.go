package formats

import (
	"errors"
	"fmt"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// maxValidationFaults bounds how many faults one validation error lists.
const maxValidationFaults = 8

// SchemaError is a schema validation failure of a config file. Its text names
// where each fault is (the location in the file) and which rule it breaks, and
// never the value found there: the value may be a secret pasted where a
// reference belongs, and every command prints this error.
type SchemaError struct {
	What   string   // the file kind, such as "profile"
	Faults []string // "at '<location>': <rule>", in the validator's order
	More   int      // faults left out beyond maxValidationFaults
	cause  error    // the validator's own error, for errors.As; never printed
}

func (e *SchemaError) Error() string {
	msg := fmt.Sprintf("validate %s: %s", e.What, strings.Join(e.Faults, "; "))
	if e.More > 0 {
		msg += fmt.Sprintf("; and %d more", e.More)
	}
	return msg
}

// Unwrap gives the validator's *jsonschema.ValidationError to errors.As. Its own
// text repeats values: print the SchemaError, never the cause.
func (e *SchemaError) Unwrap() error { return e.cause }

// schemaError turns a validator error into a *SchemaError. Any other error is
// returned wrapped as before.
func schemaError(what string, err error) error {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return fmt.Errorf("validate %s: %w", what, err)
	}
	out := &SchemaError{What: what, cause: ve}
	var walk func(v *jsonschema.ValidationError)
	walk = func(v *jsonschema.ValidationError) {
		if len(v.Causes) > 0 {
			for _, c := range v.Causes {
				walk(c)
			}
			return
		}
		if len(out.Faults) == maxValidationFaults {
			out.More++
			return
		}
		out.Faults = append(out.Faults, fmt.Sprintf("at '%s': %s", faultLocation(v.InstanceLocation), faultRule(v.ErrorKind)))
	}
	walk(ve)
	if len(out.Faults) == 0 {
		out.Faults = []string{"the document breaks the schema"}
	}
	return out
}

func faultLocation(loc []string) string {
	if len(loc) == 0 {
		return "/"
	}
	return "/" + strings.Join(loc, "/")
}

// faultRule says which rule a value breaks, from the schema's side only: the
// expected type, pattern, values or bounds, never the value that was found. Key
// names (an unknown or a missing key) are part of the file's structure and are
// named, so a typo can be found.
func faultRule(k jsonschema.ErrorKind) string {
	switch k := k.(type) {
	case *kind.Type:
		return fmt.Sprintf("must be %s, not %s", strings.Join(k.Want, " or "), k.Got)
	case *kind.Pattern:
		return fmt.Sprintf("does not match the pattern '%s' (the value is not shown)", k.Want)
	case *kind.Enum:
		want := make([]string, 0, len(k.Want))
		for _, w := range k.Want {
			want = append(want, fmt.Sprintf("%v", w))
		}
		return "must be one of " + strings.Join(want, ", ")
	case *kind.Const:
		return fmt.Sprintf("must be %v", k.Want)
	case *kind.MinLength:
		return fmt.Sprintf("must be at least %d characters long", k.Want)
	case *kind.MaxLength:
		return fmt.Sprintf("must be at most %d characters long", k.Want)
	case *kind.Required:
		return "is missing the key(s) " + strings.Join(k.Missing, ", ")
	case *kind.AdditionalProperties:
		return "has key(s) the schema does not allow: " + strings.Join(k.Properties, ", ")
	case *kind.PropertyNames:
		return "has a key whose name breaks the naming rule (the name is not shown)"
	case *kind.Minimum:
		return "must be at least " + k.Want.FloatString(0)
	case *kind.Maximum:
		return "must be at most " + k.Want.FloatString(0)
	case *kind.Format:
		return "is not a valid " + k.Want
	case nil:
		return "breaks the schema"
	}
	return fmt.Sprintf("breaks the '%s' rule", strings.Join(k.KeywordPath(), "/"))
}
