package security

import (
	"errors"
	"fmt"
)

const (
	CodeInvalidPath       = "INVALID_PATH"
	CodePolicyDenied      = "POLICY_DENIED"
	CodeNotFound          = "NOT_FOUND"
	CodeNameConflict      = "NAME_CONFLICT"
	CodePortInUse         = "PORT_IN_USE"
	CodeAmbiguousTarget   = "AMBIGUOUS_TARGET"
	CodeInvalidArgs       = "INVALID_ARGS"
	CodeConfigInvalid     = "CONFIG_INVALID"
	CodeDaemonUnavailable = "DAEMON_UNAVAILABLE"
)

type CodedError struct {
	Code    string
	Message string
	Hint    string
	Err     error
}

func (e *CodedError) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("[%s] %s (hint: %s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *CodedError) Unwrap() error {
	return e.Err
}

func NewError(code, message, hint string) *CodedError {
	return &CodedError{
		Code:    code,
		Message: message,
		Hint:    hint,
	}
}

func WrapError(code, message, hint string, err error) *CodedError {
	return &CodedError{
		Code:    code,
		Message: message,
		Hint:    hint,
		Err:     err,
	}
}

func CodeOf(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}
