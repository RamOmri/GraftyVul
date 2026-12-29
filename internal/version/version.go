package version

import (
	"os"
	"strings"
)

func Current() string {
	if v := strings.TrimSpace(os.Getenv("GRAFTYVUL_VERSION")); v != "" {
		return v
	}
	if img := strings.TrimSpace(os.Getenv("GRAFTYVUL_SELF_IMAGE")); img != "" {
		if i := strings.LastIndex(img, ":"); i >= 0 && i < len(img)-1 {
			return img[i+1:]
		}
	}
	return "unknown"
}
