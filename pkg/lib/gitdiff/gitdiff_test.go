package gitdiff

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPaths(t *testing.T) {
	const diff = `diff --git a/new.txt b/new.txt
new file mode 100644
index 0000000..257cc56
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+foo
diff --git a/old name.txt b/moved/name.txt
similarity index 100%
rename from old name.txt
rename to moved/name.txt
diff --git a/gone.txt b/gone.txt
deleted file mode 100644
index 257cc56..0000000
--- a/gone.txt
+++ /dev/null
@@ -1 +0,0 @@
-foo
diff --git "a/caf\303\251.txt" "b/caf\303\251.txt"
index 257cc56..5716ca5 100644
--- "a/caf\303\251.txt"
+++ "b/caf\303\251.txt"
@@ -1 +1 @@
-foo
+bar
diff --git a/image.png b/image.png
index 257cc56..5716ca5 100644
Binary files a/image.png and b/image.png differ
`

	got, err := Paths(diff)
	require.NoError(t, err)
	require.Equal(t, []string{"café.txt", "gone.txt", "image.png", "moved/name.txt", "new.txt", "old name.txt"}, got)

	got, err = Paths("")
	require.NoError(t, err)
	require.Empty(t, got)

	_, err = Paths("diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1,2 +1 @@\n-foo\n")
	require.ErrorContains(t, err, "parse the diff: ")
}
