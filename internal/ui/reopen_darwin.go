package ui

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
void sator_listen_reopen(void);
*/
import "C"

// reopenCh fires when SATOR Gate.app is opened while it is already running.
// macOS does not start a second copy then: it sends the running one a
// "reopen" event, and a menu bar app without a window ignores it by default.
var reopenCh = make(chan struct{}, 1)

//export satorReopen
func satorReopen() {
	select {
	case reopenCh <- struct{}{}:
	default:
	}
}

func listenReopen() { C.sator_listen_reopen() }
