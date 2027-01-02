package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/apiclient"
	"github.com/Mirai3103/scytale/internal/httpapi"
)

func TestGeneratedClientReadsInstanceStatus(t *testing.T) {
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{},
		Sessions:               staticSessions{},
		Logger:                 discardLogger(),
		Instance:               staticInstanceState{initialized: true},
		BootstrapTokenRequired: true,
	})
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)

	client, err := apiclient.NewClient(server.URL)
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.GetInstanceStatus(ctx)
	if err != nil {
		t.Fatalf("GetInstanceStatus() error = %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GetInstanceStatus() status = %d, want 200", resp.StatusCode)
	}
	var status apiclient.InstanceStatusBody
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatalf("decode InstanceStatusBody: %v", err)
	}
	if !status.Initialized || !status.BootstrapTokenRequired {
		t.Errorf("status = %+v, want initialized and bootstrap token required", status)
	}
}
