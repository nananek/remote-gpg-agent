package client

import (
	"os"
	"strings"
	"testing"
)

func TestDetectOriginFillsWhatTheProcessKnows(t *testing.T) {
	o := DetectOrigin()
	if o.Process == "" {
		t.Skip("親プロセス名が取れない環境（/proc が無い）")
	}
	if o.Argv == "" {
		t.Fatal("argv should not be empty")
	}
	if o.User == "" {
		t.Fatal("user should not be empty")
	}
	// 親は go test なので、テストバイナリ名が出るはず。
	if !strings.Contains(o.Process, "test") {
		t.Logf("parent process = %q", o.Process)
	}
}

func TestTruncateRunesKeepsShortAndCutsLong(t *testing.T) {
	if got := truncateRunes("git commit", 200); got != "git commit" {
		t.Fatalf("short = %q", got)
	}
	long := strings.Repeat("あ", 300)
	got := truncateRunes(long, 200)
	if len([]rune(got)) != 201 {
		t.Fatalf("len = %d", len([]rune(got)))
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("missing ellipsis: %q", got[len(got)-6:])
	}
}

func TestDetectOriginArgvHasTheExecutable(t *testing.T) {
	o := DetectOrigin()
	if !strings.Contains(o.Argv, os.Args[0]) {
		t.Fatalf("argv = %q", o.Argv)
	}
}
