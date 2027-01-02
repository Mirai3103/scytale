package tenancy

import "strings"

const (
	fallbackSlug  = "organization"
	minSlugLength = 2
	maxSlugLength = 64
)

// DeriveSlug turns an Organization name into its slug (#21, #35): lowercase
// ASCII letters and digits are kept, every other run of characters becomes a
// single hyphen, leading and trailing hyphens are removed, and the result is
// cut to 64 characters. When fewer than 2 valid characters remain, the slug is
// "organization".
func DeriveSlug(name string) string {
	var builder strings.Builder
	builder.Grow(len(name))
	pendingHyphen := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if pendingHyphen && builder.Len() > 0 {
				builder.WriteByte('-')
			}
			pendingHyphen = false
			builder.WriteRune(r)
			continue
		}
		pendingHyphen = true
	}
	slug := builder.String()
	if len(slug) > maxSlugLength {
		slug = slug[:maxSlugLength]
	}
	slug = strings.TrimRight(slug, "-")
	if len(slug) < minSlugLength {
		return fallbackSlug
	}
	return slug
}
