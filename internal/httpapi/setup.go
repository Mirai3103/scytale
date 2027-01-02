package httpapi

import (
	"context"
	"net/http"

	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/danielgtaylor/huma/v2"
)

type setupBody struct {
	Name             string `json:"name" doc:"Display name of the first Instance Admin User."`
	Email            string `json:"email" maxLength:"254" doc:"Email address of the first Instance Admin User; matched regardless of case and surrounding spaces."`
	Password         string `json:"password" doc:"Password of the first Instance Admin User, never trimmed."`
	OrganizationName string `json:"organization_name" doc:"Name of the first Organization."`
	BootstrapToken   string `json:"bootstrap_token,omitempty" doc:"Bootstrap token. Required when the Instance's public URL is not a loopback address."`
}

type setupInput struct {
	Body setupBody
}

type setupOutput struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
	Body      userBody
}

// registerInstanceSetup registers browser setup. The operation is public but
// still protected by cross-origin checks because it is an unsafe method. The
// response starts a web User Session in the same transaction that claims the
// Instance; the session token is returned only as an HttpOnly cookie, never in
// a JSON body.
func registerInstanceSetup(api *API) {
	Register[setupInput, setupOutput](api, AuthPublic, huma.Operation{
		OperationID: "setupInstance",
		Method:      http.MethodPost,
		Path:        "/api/v1/instance/setup",
		Summary:     "Claim the Instance and start a web User Session",
		Description: "Claims an uninitialized Instance by creating the first Instance Admin User, the first Organization and the User's Organization Membership with the admin Role, and starts a web User Session. Requires the bootstrap token unless the public URL is a loopback address. Returns 409 when the Instance is already initialized, checked before the bootstrap token.",
		Tags:        []string{"instance"},
	}, func(ctx context.Context, in *setupInput) (*setupOutput, error) {
		result, err := api.sessions.Setup(ctx, identity.SetupInput{
			Name:             in.Body.Name,
			Email:            in.Body.Email,
			Password:         redact.New(in.Body.Password),
			OrganizationName: in.Body.OrganizationName,
			BootstrapToken:   redact.New(in.Body.BootstrapToken),
			RequestInfo:      requestInfoFromContext(ctx),
		})
		if err != nil {
			return nil, err
		}
		return &setupOutput{
			SetCookie: api.sessionCookie(result.Token.Reveal(), result.ExpiresAt, result.MaxAge),
			Body:      userBodyFrom(result.User),
		}, nil
	})
}
