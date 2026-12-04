package client

import (
	"os"
	"os/user"
	"strconv"
	"strings"
)

// Origin は「誰がこの署名を頼んだか」。クライアントの自己申告であって、
// サーバは検証できない（mTLS の証明書が語るのはマシンまでで、その上で
// 何が動いているかは分からない）。承認画面に材料として出すだけに使う。
type Origin struct {
	Process string // 呼び出し元のプロセス名（git, makepkg, bash ...）
	User    string // 実行ユーザー
	Argv    string // rga の引数（長すぎるものは切る）
}

// DetectOrigin は自分の親プロセスとユーザーを拾う。取れない環境では空になる。
func DetectOrigin() Origin {
	o := Origin{User: currentUser()}
	if ppid := os.Getppid(); ppid > 0 {
		if raw, err := os.ReadFile("/proc/" + strconv.Itoa(ppid) + "/comm"); err == nil {
			o.Process = strings.TrimSpace(string(raw))
		}
	}
	o.Argv = truncateRunes(strings.Join(os.Args, " "), 200)
	return o
}

func currentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return strings.TrimSpace(os.Getenv("USER"))
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
