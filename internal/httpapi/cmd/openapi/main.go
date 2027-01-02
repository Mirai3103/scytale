// Command openapi writes the generated OpenAPI document for Scytale's HTTP
// API. It fails when an operation does not declare its authentication mode
// correctly, before writing any output file.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/Mirai3103/scytale/internal/authz"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/tenancy"
)

type uninitializedInstance struct{}

func (uninitializedInstance) Initialized(context.Context) (bool, error) {
	return false, nil
}

// noSessions only satisfies the API constructor while the OpenAPI document is
// generated; no request is served here.
type noSessions struct{}

func (noSessions) Login(context.Context, identity.LoginInput) (identity.LoginResult, error) {
	return identity.LoginResult{}, identity.ErrInvalidCredentials
}

func (noSessions) Logout(context.Context, identity.LogoutInput) error {
	return identity.ErrSessionInvalid
}

func (noSessions) Authenticate(context.Context, string) (identity.Session, error) {
	return identity.Session{}, identity.ErrSessionInvalid
}

func (noSessions) Setup(context.Context, identity.SetupInput) (identity.SetupResult, error) {
	return identity.SetupResult{}, identity.ErrBootstrapTokenInvalid
}

// noOrganizations only satisfies the API constructor while the OpenAPI
// document is generated; no request is served here.
type noOrganizations struct{}

func (noOrganizations) ListOrganizations(context.Context, authz.Principal) ([]tenancy.Organization, error) {
	return nil, nil
}

func (noOrganizations) GetOrganization(context.Context, authz.Principal, string) (tenancy.Organization, error) {
	return tenancy.Organization{}, tenancy.ErrOrganizationNotFound
}

func main() {
	outputPath := flag.String("out", "", "write the document to this file instead of standard output")
	flag.Parse()

	api := httpapi.New(httpapi.Options{
		Instance:      uninitializedInstance{},
		Sessions:      noSessions{},
		Organizations: noOrganizations{},
	})
	if err := api.ValidateAuthModes(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	document, err := api.OpenAPI().YAML()
	if err != nil {
		fmt.Fprintf(os.Stderr, "render OpenAPI document: %v\n", err)
		os.Exit(1)
	}
	if *outputPath == "" {
		if _, err := os.Stdout.Write(document); err != nil {
			fmt.Fprintf(os.Stderr, "write OpenAPI document: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := os.WriteFile(*outputPath, document, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write OpenAPI document: %v\n", err)
		os.Exit(1)
	}
}
