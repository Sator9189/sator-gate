//go:build !darwin

package ui

// reopenCh never fires outside macOS: Windows and Linux start a second copy,
// which opens the panel itself (see cmd/sator-gate).
var reopenCh chan struct{}

func listenReopen() {}
