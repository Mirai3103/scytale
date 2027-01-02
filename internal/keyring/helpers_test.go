package keyring_test

import "github.com/Mirai3103/scytale/internal/keyring/aad"

// payloadHelloFields are the caller AAD fields bound by the payload-hello
// permanent vector and by FuzzDecryptPayload.
func payloadHelloFields() []aad.Field {
	return []aad.Field{aad.Text("system"), aad.Uint32(1), aad.Text("smtp-password")}
}

// systemWrapFields are the wrapping AAD fields bound for a System DEK:
// purpose, then dek_version.
func systemWrapFields(dekVersion uint32) []aad.Field {
	return wrapFields("system", dekVersion)
}

// wrapFields builds the wrapping AAD fields for a purpose and dek_version.
func wrapFields(purpose string, dekVersion uint32) []aad.Field {
	return []aad.Field{aad.Text(purpose), aad.Uint32(dekVersion)}
}
