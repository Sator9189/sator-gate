package app

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const maxLog = 1 << 20 // 1 MB, then the old half goes to sator-gate.log.1

var logMu sync.Mutex

// Logf appends a line to sator-gate.log with owner-only permissions (0600).
func Logf(format string, args ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	p := LogPath()
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if st, err := os.Stat(p); err == nil && st.Size() > maxLog {
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_ = f.Chmod(0o600)
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
}
