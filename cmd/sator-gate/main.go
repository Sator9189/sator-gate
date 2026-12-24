// SATOR Gate freezes chosen apps the moment your network or public IP changes,
// and closes them if an allowed IP doesn't come back.
//
//	sator-gate                 start in the menu bar / tray
//	sator-gate status          what's going on right now
//	sator-gate allow [IP|CC]   allow the current IP, a given IP/subnet or a country
//	sator-gate config          print the config path
//	sator-gate autostart on|off
//	sator-gate headless        run without a tray icon (servers, Linux without a tray)
//	sator-gate version
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gofrs/flock"

	"github.com/sator/sator-gate/internal/app"
	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/guard"
	"github.com/sator/sator-gate/internal/netwatch"
	"github.com/sator/sator-gate/internal/ui"
	"github.com/sator/sator-gate/internal/update"
	"github.com/sator/sator-gate/internal/window"
)

var version = "dev"

func main() {
	attachConsole()
	if len(os.Args) > 1 {
		if err := cli(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "sator-gate:", err)
			os.Exit(1)
		}
		return
	}
	run(true)
}

func setupLang(cfg *config.Config) {
	ui.Lang = app.Language(cfg.Language)
	app.SetActiveLanguage(ui.Lang)
	config.CommentLang = ui.Lang
}

func run(tray bool) {
	if err := os.MkdirAll(app.Dir(), 0o700); err != nil {
		fatal(err)
	}
	app.HardenProfilePerms()
	ui.Lang = app.Language("auto")
	if supervise() {
		return
	}
	// One instance only. A second one (double-click, Spotlight, autostart) shows
	// the first one's panel, so opening the app always brings up a window.
	lock := flock.New(app.LockPath())
	// After an update the old version may still be exiting: wait a little for the lock.
	ok := false
	for i := 0; i < 10 && !ok; i++ {
		if ok, _ = lock.TryLock(); !ok {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if !ok {
		if data, err := os.ReadFile(app.ConfigPath()); err == nil {
			if c, err := config.Parse(data); err == nil {
				setupLang(c)
			}
		}
		if err := openPanel(""); err != nil {
			app.Notify(ui.T("already.t"), ui.T("already.b"))
		}
		return // exit 0: launchd must not restart us for this
	}
	defer lock.Unlock()

	// The comment language of a fresh config.yaml follows the system.
	ui.Lang = app.Language("auto")
	config.CommentLang = ui.Lang
	cfg, created, err := config.Load(app.ConfigPath())
	readOnlyCfg := false
	if err != nil {
		readOnlyCfg = true
		backup := app.ConfigPath() + ".broken-" + time.Now().Format("20060102-150405")
		if raw, rerr := os.ReadFile(app.ConfigPath()); rerr == nil {
			if werr := os.WriteFile(backup, raw, 0o600); werr == nil {
				_ = os.Chmod(backup, 0o600)
				app.Logf("config.yaml damaged (%v); backup saved to %s, auto-save disabled", err, backup)
			} else {
				app.Logf("config.yaml damaged (%v); failed to write backup (%v), auto-save disabled", err, werr)
			}
		} else {
			app.Logf("config.yaml: %v (safe paused defaults, auto-save disabled)", err)
		}
		app.Notify(ui.T("cfg.error.t"), ui.T("cfg.error.b", err))
		if lg, lerr := config.LoadLastGood(app.ConfigPath()); lerr == nil {
			cfg = lg
			app.Logf("loaded protected apps list from config.yaml.last-good in safe read-only pause mode")
		} else {
			cfg = config.Default()
		}
		cfg.Allow = config.Allow{}
		cfg.AppRules = map[string]config.Allow{}
		cfg.TrustedNetworks = nil
		cfg.BlockWhenOffline = true
		cfg.NeverClose = true
		cfg.FreezeOnNetworkChange = true
		cfg.AllowInitialized = true // never auto-allow while config is damaged
	}
	setupLang(cfg)
	if created && os.Getenv("SATOR_GATE_DIR") == "" {
		// First start: run at login by default, it's a kill switch after all.
		_ = app.SetAutostart(true)
	}
	app.Logf("SATOR Gate %s started", version)
	update.Cleanup()

	ctx, cancel := context.WithCancel(context.Background())
	r := app.NewRunner(ctx, cfg, readOnlyCfg)
	r.OnConfigError = func(err error) { app.Notify(ui.T("cfg.error.t"), ui.T("cfg.error.b", err)) }
	stats := app.LoadStats()
	srv := &ui.Server{G: r.G, Stats: stats, Version: version}
	if err := srv.Start(ctx); err != nil {
		app.Logf("panel server: %v", err)
	}
	if tray {
		r.G.SetAwaitOnboarding(srv.OnboardingPending)
	}
	srv.StartExt(ctx)

	done := make(chan struct{})
	go func() { r.Run(); close(done) }()
	go app.PingLoop(ctx, version, func() bool { return r.G.Snapshot(time.Now()).Config.UsagePing == "on" })
	go app.TG.PollActions(ctx, func() bool {
		return r.G.Snapshot(time.Now()).Config.TelegramActions
	}, func(cmd string) {
		now := time.Now()
		switch cmd {
		case "check":
			r.G.CheckNow(now)
		case "pause15":
			r.G.Pause(now, 15*time.Minute)
		}
	})
	go func() {
		// Notice a /stop in the bot, so the panel doesn't show a dead link.
		for ctx.Err() == nil {
			if app.TG.IsLinked() {
				c, cancel := context.WithTimeout(ctx, 15*time.Second)
				app.TG.Refresh(c)
				cancel()
			}
			select {
			case <-ctx.Done():
			case <-time.After(30 * time.Minute):
			}
		}
	}()
	stop := func() {
		cancel()
		<-done // Run un-freezes everything before returning
		app.Logf("SATOR Gate stopped")
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	if !tray {
		r.G.OnChange(func(snap guard.Snapshot, evs []guard.Event) {
			stats.Record(snap.Counters, time.Now())
			ui.HeadlessRender(snap, evs)
		})
		<-sig
		stop()
		return
	}
	t := &ui.Tray{G: r.G, Version: version, OnQuit: stop, UpdateCheck: cfg.UpdateCheck, Stats: stats}
	srv.UpdateAvailable, srv.UpdateInfo, srv.InstallUpdate = t.UpdateAvailable, t.UpdateInfo, t.InstallUpdate
	srv.OpenPanel = ui.OpenPanel
	t.Onboarding = srv.OnboardingPending
	go func() {
		<-sig
		stop()
		os.Exit(0)
	}()
	t.Run()
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "sator-gate:", err)
	os.Exit(1)
}

func cli(args []string) error {
	// Headless enters run(false) directly so a damaged config.yaml uses the same
	// safe read-only recovery mode as the GUI app instead of aborting early.
	if args[0] == "headless" {
		run(false)
		return nil
	}
	// Read, never create: the first start of the app itself must see a missing
	// config, that's how it knows to turn on autostart and allow the current IP.
	cfg := config.Default()
	if data, err := os.ReadFile(app.ConfigPath()); err == nil {
		if cfg, err = config.Parse(data); err != nil {
			return fmt.Errorf("%s: %w", app.ConfigPath(), err)
		}
	}
	setupLang(cfg)
	switch args[0] {
	case "status":
		return status(cfg)
	case "allow":
		return allow(cfg, args[1:])
	case "config":
		fmt.Println(app.ConfigPath())
		return nil
	case "autostart":
		if len(args) < 2 || (args[1] != "on" && args[1] != "off") {
			return errors.New("usage: sator-gate autostart on|off")
		}
		return app.SetAutostart(args[1] == "on")
	case "panel":
		page := ""
		if len(args) > 1 {
			page = args[1]
		}
		return openPanel(page)
	case "popover":
		return runPopover()
	case "version", "--version", "-v":
		fmt.Println("sator-gate", version)
		return nil
	case "help", "--help", "-h":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}

const usage = `SATOR Gate: local shield and AI route monitor for apps.

  sator-gate                 start in the menu bar / tray
  sator-gate status          current IP, country and state
  sator-gate allow           allow the current verified IP
  sator-gate allow 1.2.3.4   allow an IP or a subnet (1.2.3.0/24)
  sator-gate allow NL        allow a country
  sator-gate config          print the config file path
  sator-gate autostart on|off
  sator-gate panel           open the SATOR Gate panel
  sator-gate headless        run without a tray icon
  sator-gate version
`

func status(cfg *config.Config) error {
	s, serr := app.ReadState()
	running := serr == nil && processAlive(s.PID) && time.Since(s.Updated) < 2*time.Minute
	if running {
		if s.IP != "" {
			fmt.Println("IP:     ", ui.IPWithCountry(s.IP, s.Country))
		} else {
			fmt.Println("IP:      -", "(checking/offline)")
		}
		fmt.Println("SATOR Gate:", s.Line)
		if len(s.Apps) > 0 {
			fmt.Println("Apps:   ", strings.Join(s.Apps, ", "))
		}
		fmt.Println("Updated:", s.Updated.Local().Format("15:04:05"))
		fmt.Println("Config: ", app.ConfigPath())
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	geo := netwatch.NewGeo()
	if cfg.SplitMode {
		routes := netwatch.CheckRoutes(ctx, netwatch.TargetsForConfig(cfg.Apps, cfg.CustomApps), 5*time.Second)
		ip, cc, votes, others := netwatch.ConsensusRouteIP(routes)
		if ip == "" {
			fmt.Println("AI IP:   -", "(offline)")
		} else {
			if cc == "" {
				cc = geo.Country(ctx, ip, 4*time.Second)
			}
			fmt.Printf("AI IP:   %s (routes=%d)\n", ui.IPWithCountry(ip, cc), votes)
			if len(others) > 0 {
				fmt.Println("         split routes disagree:", strings.Join(others, ", "))
			}
		}
	} else {
		r, err := netwatch.PublicIP(ctx, cfg.IPServices, 5*time.Second, false, cfg.Need())
		if err != nil {
			fmt.Println("IP:      -", "(offline)")
		} else {
			fmt.Println("IP:     ", ui.IPWithCountry(r.IP, geo.Country(ctx, r.IP, 4*time.Second)))
			if len(r.Others) > 0 {
				fmt.Println("         other services say:", strings.Join(r.Others, ", "))
			}
		}
		if r6, err := netwatch.PublicIP(ctx, cfg.IPv6Services, 4*time.Second, true, 1); err == nil {
			fmt.Println("IPv6:   ", ui.IPWithCountry(r6.IP, geo.Country(ctx, r6.IP, 4*time.Second)))
		}
	}
	fmt.Println("SATOR Gate: not running")
	fmt.Println("Config: ", app.ConfigPath())
	return nil
}

func allow(cfg *config.Config, args []string) error {
	var what string
	switch {
	case len(args) == 0:
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if cfg.SplitMode {
			targets := netwatch.TargetsForConfig(cfg.Apps, cfg.CustomApps)
			routes := netwatch.CheckRoutes(ctx, targets, 5*time.Second)
			ip, _, votes, others := netwatch.ConsensusRouteIP(routes)
			need := min(max(1, cfg.MinAgree), max(1, netwatch.CountIPTargets(targets)))
			if ip == "" {
				return errors.New("AI routes unreachable: nothing to allow")
			}
			if len(others) > 0 {
				return fmt.Errorf("AI routes disagree (%s vs %s): refusing to allow", ip, strings.Join(others, ", "))
			}
			if votes < need {
				return fmt.Errorf("only %d of %d AI routes confirmed %s: refusing to allow", votes, need, ip)
			}
			cfg.Allow.AddIP(ip)
			what = ip + " (AI route)"
		} else {
			r, err := netwatch.PublicIP(ctx, cfg.IPServices, 5*time.Second, false, cfg.Need())
			if err != nil {
				return errors.New("no internet: nothing to allow")
			}
			if !r.Confirmed(cfg.Need()) {
				if len(r.Others) > 0 {
					return fmt.Errorf("IP services disagree (%s vs %s): refusing to allow", r.IP, strings.Join(r.Others, ", "))
				}
				return fmt.Errorf("only %d of %d IP services confirmed %s: refusing to allow", r.Votes, cfg.Need(), r.IP)
			}
			cfg.Allow.AddIP(r.IP)
			what = r.IP
			if cfg.CheckIPv6 {
				if r6, err := netwatch.PublicIP(ctx, cfg.IPv6Services, 4*time.Second, true, 1); err == nil && r6.Confirmed(1) && len(r6.Others) == 0 {
					cfg.Allow.AddIP(r6.IP)
					what += ", " + r6.IP
				}
			}
		}
	case len(args[0]) == 2 && !strings.ContainsAny(args[0], ".:/"):
		cfg.Allow.AddCountry(args[0])
		what = strings.ToUpper(args[0])
	default:
		if _, err := config.ParseIPOrNet(args[0]); err != nil {
			return err
		}
		cfg.Allow.AddIP(args[0])
		what = args[0]
	}
	cfg.AllowInitialized = true
	if err := config.Save(app.ConfigPath(), cfg); err != nil {
		return err
	}
	fmt.Println("allowed:", what)
	return nil
}

// runPopover is the tray window: SATOR Gate starts it hidden and sends it "toggle"
// lines on stdin when the icon is clicked. Not for people, so not in usage.
func runPopover() error {
	p, err := ui.ReadPanelInfo()
	if err != nil {
		return errors.New("SATOR Gate is not running")
	}
	return window.Popover(p.URL+"pop.html?t="+p.Token, os.Stdin)
}

// openPanel shows the running SATOR Gate's panel in a window (or the browser on Linux).
func openPanel(page string) error {
	p, err := ui.ReadPanelInfo()
	if err != nil {
		return errors.New("SATOR Gate is not running: start it first")
	}
	url := p.URL + "?t=" + p.Token
	if page != "" && !strings.ContainsAny(page, "?#&/") {
		url += "#" + page
	}
	if err := window.Open(url, "SATOR Gate", ui.T("panel.close"), ui.T("panel.quit")); err != nil {
		return app.OpenURL(url)
	}
	return nil
}
