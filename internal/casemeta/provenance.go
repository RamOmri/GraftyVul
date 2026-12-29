package casemeta

import (
	"crypto/sha256"
	"encoding/hex"
	"runtime/debug"
	"slices"
	"strings"
)

// PromptDigest is one sha256 over every named system prompt, so a change to
// any agent's prompt changes the digest a case records.
func PromptDigest(sets ...map[string]string) string {
	merged := map[string]string{}
	for _, set := range sets {
		for name, prompt := range set {
			merged[name] = prompt
		}
	}
	if len(merged) == 0 {
		return ""
	}

	names := make([]string, 0, len(merged))
	for name := range merged {
		names = append(names, name)
	}
	slices.Sort(names)

	h := sha256.New()
	for _, name := range names {
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write([]byte(merged[name]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ImageDigest returns the sha256 digest pinned in an image reference, or ""
// when the reference names only a tag.
func ImageDigest(ref string) string {
	_, digest, ok := strings.Cut(strings.TrimSpace(ref), "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") {
		return ""
	}
	return digest
}

// GeneratorCommit is the VCS revision stamped into the running binary, or ""
// when it was built without VCS stamping.
func GeneratorCommit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}
