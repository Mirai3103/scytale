package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/danielgtaylor/huma/v2"
)

const (
	problemType        = "about:blank"
	problemContentType = "application/problem+json"
	redactedDetail     = "invalid value"
	malformedDetail    = "malformed request"
	unsupportedDetail  = "unsupported content type"
)

// Code is a stable machine-readable error code. Clients may rely on it.
type Code string

const (
	CodeBadRequest           Code = "bad_request"
	CodeUnauthenticated      Code = "unauthenticated"
	CodeInvalidCredentials   Code = "invalid_credentials" //nolint:gosec // stable error code, not a credential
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
	Errors    []FieldError `json:"errors" nullable:"false" doc:"Per-field or per-part error details."`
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
	if !isCanonicalPath(r.URL.Path) {
		// ServeMux would redirect non-canonical paths, echoing the request
		// query in an HTML redirect. Answer with a value-free 404 problem
		// instead, never a method lookup and never the UI.
		problem := problemFor(http.StatusNotFound, CodeNotFound, "The resource was not found.")
		problem.RequestID = requestID
		writeProblem(w, problem)
		return
	}
	if allowed := a.allowedMethods(r.URL.Path); len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		problem := problemFor(http.StatusMethodNotAllowed, CodeMethodNotAllowed, "The method is not allowed for this resource.")
		problem.RequestID = requestID
		writeProblem(w, problem)
		return
	}
	if a.ui != nil && !isAPIPath(r.URL.Path) {
		// Non-API paths belong to the single-page application, including
		// client-side routes that have no server route of their own.
		a.ui.ServeHTTP(w, r)
		return
	}
	problem := problemFor(http.StatusNotFound, CodeNotFound, "The resource was not found.")
	problem.RequestID = requestID
	writeProblem(w, problem)
}

// allowedMethods returns the distinct methods declared for any route matching
// path, including templated paths such as /api/v1/organizations/{organization_id},
// sorted for the Allow header. Non-canonical paths have no allowed methods.
func (a *API) allowedMethods(path string) []string {
	if !isCanonicalPath(path) {
		return nil
	}
	var methods []string
	for _, info := range a.operations {
		if pathMatches(info.Path, path) {
			methods = append(methods, info.Method)
		}
	}
	slices.Sort(methods)
	return slices.Compact(methods)
}

func writeProblem(w http.ResponseWriter, problem *Problem) {
	body, err := json.Marshal(problem)
	w.Header().Set("Content-Type", problemContentType)
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		w.WriteHeader(problem.Status)
		return
	}
	body = append(body, '\n')
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(problem.Status)
	_, _ = w.Write(body)
}

func init() {
	// Huma's default ErrorDetail echoes the submitted value, and its default
	// validation matches JSON keys case-insensitively. Override both so
	// validation errors use our value-free RFC 9457 model and keys that differ
	// in case cannot bypass field constraints.
	huma.ValidateStrictCasing = true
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
	switch status {
	case http.StatusBadRequest:
		// Huma reports JSON syntax errors with a message derived from the
		// submitted body. Keep the location and replace the text so no part of
		// the body can be echoed.
		for i := range fields {
			fields[i].Message = malformedDetail
		}
	case http.StatusUnsupportedMediaType:
		// Huma includes the submitted Content-Type value in its message.
		for i := range fields {
			fields[i].Message = unsupportedDetail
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

// fieldErrors converts Huma error details into field errors whose messages are
// guaranteed to contain no submitted input and whose locations never name an
// unknown field supplied by the caller.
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
			out = append(out, FieldError{Location: "", Message: redactedDetail})
			continue
		}
		if detail == nil {
			continue
		}
		location := detail.Location
		if fieldLocation, ok := requiredPropertyLocation(detail.Location, detail.Message); ok {
			location = fieldLocation
		}
		switch detail.Message {
		case "unexpected property", "unknown query parameter":
			// The location Huma built appends the submitted name. Report only
			// the top-level location so an unknown field name is never echoed.
			location = topLevelLocation(location)
		}
		out = append(out, FieldError{
			Location: location,
			Message:  safeMessage(detail.Message),
		})
	}
	return out
}

// requiredPropertyLocation turns Huma's parent-located "expected required
// property <name> to be present" error into an error at the missing property
// so a client can show it on the matching field. The property name comes from
// the schema, never from submitted input.
func requiredPropertyLocation(location, message string) (string, bool) {
	const (
		prefix = "expected required property "
		suffix = " to be present"
	)
	if !strings.HasPrefix(message, prefix) || !strings.HasSuffix(message, suffix) {
		return "", false
	}
	name := strings.TrimSuffix(strings.TrimPrefix(message, prefix), suffix)
	if name == "" || strings.ContainsAny(name, ".[] ") {
		return "", false
	}
	if location == "" {
		return name, true
	}
	return location + "." + name, true
}

// topLevelLocation strips every field or index segment from a Huma location,
// leaving body, query, header, path or cookie.
func topLevelLocation(location string) string {
	if i := strings.IndexAny(location, ".["); i >= 0 {
		return location[:i]
	}
	return location
}

// safeMessage returns message only when it is a Huma validation message built
// from the schema alone. Any message that may contain submitted input, such as
// a format parser error, becomes redactedDetail.
func safeMessage(message string) string {
	if isValueFreeMessage(message) {
		return message
	}
	return redactedDetail
}

var valueFreeMessages = map[string]struct{}{
	"unknown query parameter": {},

	"unexpected property":                                             {},
	"write only property is non-zero":                                 {},
	"expected value to match at least one schema but matched none":    {},
	"expected value to match exactly one schema but matched none":     {},
	"expected value to match exactly one schema but matched multiple": {},
	"expected value to not match schema":                              {},
	"expected propertyName value to be present in object":             {},
	"expected boolean":                                            {},
	"expected integer":                                            {},
	"expected number":                                             {},
	"expected string":                                             {},
	"expected string to be base64 encoded":                        {},
	"expected array":                                              {},
	"expected object":                                             {},
	"expected array items to be unique":                           {},
	"expected string to be RFC 3339 date-time":                    {},
	"expected string to be RFC 1123 date-time":                    {},
	"expected string to be RFC 3339 date":                         {},
	"expected string to be RFC 3339 time":                         {},
	"expected string to be RFC 5890 hostname":                     {},
	"expected string to be RFC 2673 ipv4":                         {},
	"expected string to be RFC 2373 ipv6":                         {},
	"expected string to be either RFC 2673 ipv4 or RFC 2373 ipv6": {},
	"expected string to be RFC 6570 uri-template":                 {},
	"expected string to be RFC 6901 json-pointer":                 {},
	"expected string to be RFC 6901 relative-json-pointer":        {},
	"expected at most one value, but received multiple values":    {},
	"required query parameter is missing":                         {},
	"required path parameter is missing":                          {},
	"required header parameter is missing":                        {},
	"required cookie parameter is missing":                        {},
	"unparsable value":                                            {},
	"invalid integer":                                             {},
	"invalid float":                                               {},
	"invalid boolean":                                             {},
	"invalid url.URL value":                                       {},
}

// valueFreePrefixes are Huma messages whose remaining text is filled from the
// schema only: numeric bounds, lengths, enum values, pattern text and schema
// property names. Messages that format submitted values (email, duration, URI,
// UUID, regular expression) are deliberately absent and become redactedDetail.
var valueFreePrefixes = []string{
	`expected value to be one of "`,
	"expected number >= ",
	"expected number > ",
	"expected number <= ",
	"expected number < ",
	"expected number to be a multiple of ",
	"expected length >= ",
	"expected length <= ",
	"expected array length >= ",
	"expected array length <= ",
	"expected object with at least ",
	"expected object with at most ",
	"expected string to match pattern ",
	"expected required property ",
	"expected property ",
}

func isValueFreeMessage(message string) bool {
	if _, ok := valueFreeMessages[message]; ok {
		return true
	}
	for _, prefix := range valueFreePrefixes {
		if strings.HasPrefix(message, prefix) {
			return true
		}
	}
	return false
}

type domainErrorMapping struct {
	target error
	status int
	code   Code
	detail string
}

// validationErrorMapping maps a domain validation error to the request field
// whose rule it names. The error text is a fixed rule message and never
// contains the submitted value.
type validationErrorMapping struct {
	target   error
	location string
}

// validationErrorMappings turns the shared bootstrap and password validation
// errors into 422 field errors on the matching setup fields.
var validationErrorMappings = []validationErrorMapping{
	{target: identity.ErrInvalidUserName, location: "body.name"},
	{target: identity.ErrUserNameBlank, location: "body.name"},
	{target: identity.ErrUserNameControlCharacter, location: "body.name"},
	{target: identity.ErrUserNameInvalidUTF8, location: "body.name"},
	{target: identity.ErrInvalidEmail, location: "body.email"},
	{target: identity.ErrPasswordTooShort, location: "body.password"},
	{target: identity.ErrPasswordTooLong, location: "body.password"},
	{target: identity.ErrPasswordControlCharacter, location: "body.password"},
	{target: identity.ErrPasswordInvalidUTF8, location: "body.password"},
	{target: tenancy.ErrInvalidOrganizationName, location: "body.organization_name"},
	{target: tenancy.ErrOrganizationNameBlank, location: "body.organization_name"},
	{target: tenancy.ErrOrganizationNameControlCharacter, location: "body.organization_name"},
	{target: tenancy.ErrOrganizationNameInvalidUTF8, location: "body.organization_name"},
}

// domainErrorMappings maps module errors to statuses. Modules never choose
// HTTP statuses themselves; every mapping lives here.
var domainErrorMappings = []domainErrorMapping{
	{
		target: identity.ErrAlreadyInitialized,
		status: http.StatusConflict,
		code:   CodeConflict,
		detail: "The Instance is already initialized.",
	},
	{
		target: identity.ErrBootstrapTokenInvalid,
		status: http.StatusForbidden,
		code:   CodeForbidden,
		detail: "The bootstrap token is not valid.",
	},
	{
		target: identity.ErrEmailInUse,
		status: http.StatusConflict,
		code:   CodeConflict,
		detail: "The email is already in use.",
	},
	{
		target: tenancy.ErrSlugInUse,
		status: http.StatusConflict,
		code:   CodeConflict,
		detail: "The Organization slug is already in use.",
	},
	{
		target: identity.ErrInstanceStateMissing,
		status: http.StatusServiceUnavailable,
		code:   CodeServiceUnavailable,
		detail: "The Instance state is not available yet.",
	},
	{
		target: identity.ErrInvalidCredentials,
		status: http.StatusUnauthorized,
		code:   CodeInvalidCredentials,
		detail: "Invalid email or password.",
	},
	{
		target: identity.ErrSessionInvalid,
		status: http.StatusUnauthorized,
		code:   CodeUnauthenticated,
		detail: "Authentication is required.",
	},
	{
		target: tenancy.ErrOrganizationNotFound,
		status: http.StatusNotFound,
		code:   CodeNotFound,
		detail: "The Organization was not found.",
	},
	{
		target: tenancy.ErrInvalidOrganizationID,
		status: http.StatusBadRequest,
		code:   CodeBadRequest,
		detail: "The Organization ID is malformed.",
	},
	{
		target: tenancy.ErrUnsupportedPrincipal,
		status: http.StatusForbidden,
		code:   CodeForbidden,
		detail: "The request is not allowed.",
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
	for _, mapping := range validationErrorMappings {
		if errors.Is(err, mapping.target) {
			validation := problemFor(http.StatusUnprocessableEntity, CodeValidationFailed, "The request failed validation.")
			validation.Errors = []FieldError{{Location: mapping.location, Message: err.Error()}}
			validation.RequestID = requestIDFromContext(ctx)
			return validation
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
