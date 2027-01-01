//go:build linttest

// Package linttest holds a sample that the operation-registration lint rule must reject.
package linttest

import (
	"context"

	"github.com/danielgtaylor/huma/v2"
)

type input struct{}

type output struct{}

// SampleRegister registers an operation directly, bypassing httpapi.register.
func SampleRegister(api huma.API) {
	huma.Register[input, output](api, huma.Operation{Method: "GET", Path: "/sample"}, func(context.Context, *input) (*output, error) {
		return nil, nil
	})
}
