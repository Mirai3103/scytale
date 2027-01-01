package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/danielgtaylor/huma/v2"
)

const (
	problemType        = "about:blank"
	problemContentType = "application/problem+json"
	redactedDetail     = "invalid value"
)

// Code is a stable machine-readable error code. Clients may rely on it.
type Code string

const (
	CodeBadRequest           Code = "bad_request"
	CodeUnauthenticated      Code = "unauthenticated"
	CodeForbidden            Code = "forbidden"
	CodeNotFound             Code = "not_found"
	CodeMethodNotAllowed     Code = "method_not_allowed"
	CodeConflict             Code = "conflict"
	CodePayloadTooLarge      Code = "payload_too_large"
	CodeUnsupportedMediaType Code = "unsupported_media_type"
	CodeValidationFailed     Code = "validation_failed"
	CodeRateLimited          Code = "rate_limited"
	CodeInternal             Code = "internal_error"
	CodeServiceUnavailable   Code = "service_unavailable"
	CodeRequestFailed        Code = "request_failed"
)

// FieldError describes one invalid or malformed part of a request without
// repeating the submitted value.
type FieldError struct {
	Location string `json:"location" doc:"Where the error is, for example body.email or query.limit."`
	Message  string `json:"message" doc:"What is wrong, without repeating the submitted value."`
}

// Problem is the RFC 9457 error body returned by every API operation.
type Problem struct {
	Type      string       `json:"type" doc:"URI reference identifying the problem type."`
	Title     string       `json:"title" doc:"Short summary of the problem type."`
	Status    int          `json:"status" doc:"HTTP status code."`
	Detail    string       `json:"detail" doc:"Explanation specific to this occurrence."`
	Code      Code         `json:"code" doc:"Stable machine-readable error code."`
	RequestID string       `json:"request_id" doc:"Request ID, also returned in the X-Request-Id header."`
	Errors    []FieldError `json:"errors" doc:"Per-field or per-part error details."`
}

// GetStatus implements huma.StatusError.
func (p *Problem) GetStatus() int {
	return p.Status
}

// Error implements error.
func (p *Problem) Error() string {
	return p.Detail
}

// ContentType implements huma.ContentTypeFilter so errors are RFC 9457
// problem documents.
func (p *Problem) ContentType(contentType string) string {
	if contentType == "application/json" {
		return problemContentType
	}
	return contentType
}

// fallback answers requests that no operation handles with an RFC 9457 error.
func (a *API) fallback(w http.ResponseWriter, r *http.Request) {
	requestID := requestIDFromContext(r.Context())
	if allowed := a.allowedMethods(r.URL.Path); len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		problem := problemFor(http.StatusMethodNotAllowed, CodeMethodNotAllowed, "The method is not allowed for this resource.")
		problem.RequestID = requestID
		writeProblem(w, problem)
		return
	}
	problem := problemFor(http.StatusNotFound, CodeNotFound, "The resource was not found.")
	problem.RequestID = requestID
	writeProblem(w, problem)
}

func (a *API) allowedMethods(path string) []string {
	var methods []string
	for _, info := range a.operations {
		if info.Path == path {
			methods = append(methods, info.Method)
		}
	}
	sort.Strings(methods)
	return methods
}

func writeProblem(w http.ResponseWriter, problem *Problem) {
	w.Header().Set("Content-Type", problemContentType)
	w.WriteHeader(problem.Status)
	_ = json.NewEncoder(w).Encode(problem)
}

func init() {
	// Huma's default ErrorDetail echoes the submitted value. Override its error
	// factory so every validation error uses our value-free RFC 9457 model.
	huma.NewError = func(status int, _ string, errs ...error) huma.StatusError {
		return newProblem(status, errs...)
	}
	huma.NewErrorWithContext = func(ctx huma.Context, status int, _ string, errs ...error) huma.StatusError {
		problem := newProblem(status, errs...)
		problem.RequestID = requestIDFromContext(ctx.Context())
		return problem
	}
}

func newProblem(status int, errs ...error) *Problem {
	code, detail := defaultProblem(status)
	fields := fieldErrors(errs)
	if status == http.StatusBadRequest {
		// Huma reports JSON syntax errors with a message derived from the
		// submitted body. Keep the location and replace the text so no part of
		// the body can be echoed.
		for i := range fields {
			fields[i].Message = "malformed request"
		}
	}
	return &Problem{
		Type:      problemType,
		Title:     http.StatusText(status),
		Status:    status,
		Detail:    detail,
		Code:      code,
		RequestID: "",
		Errors:    fields,
	}
}

func problemFor(status int, code Code, detail string, errs ...error) *Problem {
	title := http.StatusText(status)
	return &Problem{
		Type:      problemType,
		Title:     title,
		Status:    status,
		Detail:    detail,
		Code:      code,
		RequestID: "",
		Errors:    fieldErrors(errs),
	}
}

func defaultProblem(status int) (Code, string) {
	switch status {
	case http.StatusBadRequest:
		return CodeBadRequest, "The request is malformed."
	case http.StatusUnauthorized:
		return CodeUnauthenticated, "Authentication is required."
	case http.StatusForbidden:
		return CodeForbidden, "The request is not allowed."
	case http.StatusNotFound:
		return CodeNotFound, "The resource was not found."
	case http.StatusMethodNotAllowed:
		return CodeMethodNotAllowed, "The method is not allowed for this resource."
	case http.StatusConflict:
		return CodeConflict, "The request conflicts with the current state."
	case http.StatusRequestEntityTooLarge:
		return CodePayloadTooLarge, "The request body exceeds the 1 MiB limit."
	case http.StatusUnsupportedMediaType:
		return CodeUnsupportedMediaType, "The request content type is not supported."
	case http.StatusUnprocessableEntity:
		return CodeValidationFailed, "The request failed validation."
	case http.StatusTooManyRequests:
		return CodeRateLimited, "Too many requests."
	case http.StatusInternalServerError:
		return CodeInternal, "An internal error occurred."
	case http.StatusServiceUnavailable:
		return CodeServiceUnavailable, "The service is temporarily unavailable."
	default:
		return CodeRequestFailed, "The request could not be completed."
	}
}

// fieldErrors converts Huma error details into value-free field errors.
func fieldErrors(errs []error) []FieldError {
	out := make([]FieldError, 0, len(errs))
	for _, err := range errs {
		if err == nil {
			continue
		}
		var detail *huma.ErrorDetail
		if converted, ok := err.(huma.ErrorDetailer); ok {
			detail = converted.ErrorDetail()
		} else if !errors.As(err, &detail) {
			out = append(out, FieldError{Location: "", Message: err.Error()})
			continue
		}
		if detail == nil {
			continue
		}
		out = append(out, FieldError{
			Location: detail.Location,
			Message:  safeMessage(detail.Message, detail.Value),
		})
	}
	return out
}

// safeMessage drops a message that repeats the submitted value, for example a
// time.ParseDuration error quoting an invalid duration.
func safeMessage(message string, value any) string {
	if message == "" {
		return redactedDetail
	}
	if value == nil || !echoesValue(message, value) {
		return message
	}
	return redactedDetail
}

func echoesValue(message string, value any) bool {
	var submitted string
	if s, ok := value.(string); ok {
		submitted = s
	} else {
		submitted = fmt.Sprint(value)
	}
	if submitted == "" || submitted == "<nil>" {
		return false
	}
	if strings.Contains(message, submitted) {
		return true
	}
	quoted := strconv.Quote(submitted)
	inner := quoted[1 : len(quoted)-1]
	return inner != submitted && strings.Contains(message, inner)
}

type domainErrorMapping struct {
	target error
	status int
	code   Code
	detail string
}

// domainErrorMappings maps module errors to statuses. Modules never choose
// HTTP statuses themselves; every mapping lives here.
var domainErrorMappings = []domainErrorMapping{
	{
		target: identity.ErrInstanceStateMissing,
		status: http.StatusServiceUnavailable,
		code:   CodeServiceUnavailable,
		detail: "The Instance state is not available yet.",
	},
}

// mapError translates an error returned by an operation handler into the
// RFC 9457 problem that the client receives. Unmapped errors are logged with
// the request ID and reported as a generic internal error.
func (a *API) mapError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var problem *Problem
	if errors.As(err, &problem) {
		if problem.RequestID == "" {
			problem.RequestID = requestIDFromContext(ctx)
		}
		return problem
	}
	for _, mapping := range domainErrorMappings {
		if errors.Is(err, mapping.target) {
			mapped := problemFor(mapping.status, mapping.code, mapping.detail)
			mapped.RequestID = requestIDFromContext(ctx)
			return mapped
		}
	}
	if a.logger != nil {
		a.logger.ErrorContext(ctx, "unhandled error",
			slog.String("request_id", requestIDFromContext(ctx)),
			slog.String("error", err.Error()),
		)
	}
	internal := newProblem(http.StatusInternalServerError)
	internal.RequestID = requestIDFromContext(ctx)
	return internal
}
