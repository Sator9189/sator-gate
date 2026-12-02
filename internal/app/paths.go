// Package app holds the OS glue: where files live, logging, notifications,
// autostart, opening files and links, and the loop that drives the guard.
package app

import (
	"os"
	"path/filepath"
	"runtime"
)

// Dir is where SATOR Gate keeps config.yaml, the log and the state file.
func Dir() string {
	if d := os.Getenv("SATOR_GATE_DIR"); d != "" {
		return d // a separate profile for development and screenshots
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	name := "SATOR Gate"
	if runtime.GOOS == "linux" {
		name = "sator-gate"
	}
	return filepath.Join(base, name)
}

func ConfigPath() string { return filepath.Join(Dir(), "config.yaml") }
func LogPath() string    { return filepath.Join(Dir(), "sator-gate.log") }
func StatePath() string  { return filepath.Join(Dir(), "state.json") }
func LockPath() string   { return filepath.Join(Dir(), "sator-gate.lock") }

const (
	AppName     = "SATOR Gate"
	RepoURL     = "https://github.com/Sator9189/sator-gate"
	StudioURL   = "https://github.com/Sator9189/sator-gate"
	TelegramURL = ""
)
