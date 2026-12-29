package casepipeline

import (
	"reflect"
	"testing"
)

func TestParseBinaryNumstat(t *testing.T) {
	out := "5\t2\tsrc/foo.go\n" +
		"-\t-\tapp\n" +
		"12\t0\tsrc/bar.go\n" +
		"-\t-\tsrc/assets/logo.png\n" +
		"0\t0\tempty.txt\n"

	got := parseBinaryNumstat(out)
	want := []string{"app", "src/assets/logo.png"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseBinaryNumstat = %v, want %v", got, want)
	}
}

func TestParseBinaryNumstatNoBinaries(t *testing.T) {
	if got := parseBinaryNumstat("5\t2\tsrc/foo.go\n1\t1\tsrc/bar.go\n"); got != nil {
		t.Fatalf("parseBinaryNumstat = %v, want nil", got)
	}
	if got := parseBinaryNumstat(""); got != nil {
		t.Fatalf("parseBinaryNumstat(empty) = %v, want nil", got)
	}
}
