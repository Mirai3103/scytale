// Command openapi writes the generated OpenAPI document for Scytale's HTTP
// API. It fails when an operation does not declare its authentication mode
// correctly, before writing any output file.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/Mirai3103/scytale/internal/httpapi"
)

type uninitializedInstance struct{}

func (uninitializedInstance) Initialized(context.Context) (bool, error) {
	return false, nil
}

func main() {
	outputPath := flag.String("out", "", "write the document to this file instead of standard output")
	flag.Parse()

	api := httpapi.New(httpapi.Options{Instance: uninitializedInstance{}})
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
