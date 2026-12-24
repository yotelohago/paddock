package main

import (
	"context"
	"errors"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// No Sleep, faked: the session is remembered and reported, nothing is held.
// Every fifth machine says it can't (an OpenRC box) so the apps show why.

func (a *agent) noSleepStatus() *protocol.NoSleepStatus {
	a.noSleepMu.Lock()
	defer a.noSleepMu.Unlock()
	if len(a.hostname)%5 == 0 {
		return &protocol.NoSleepStatus{Reason: "systemd-logind isn't running (OpenRC or another init): nothing to ask to stay awake", AutoRestart: a.autoRestartLocked()}
	}
	s := a.noSleep
	s.Supported, s.Options = true, []string{protocol.NoSleepOptionDisplay, protocol.NoSleepOptionLid}
	ten := 10
	s.SleepAfterMin = &ten
	s.AutoRestart = a.autoRestartLocked()
	if s.Active && s.Until != nil && !s.Until.After(time.Now()) {
		a.noSleep = protocol.NoSleepStatus{}
		s.Active, s.Until, s.Since, s.Display, s.Lid = false, nil, nil, false, false
	}
	return &s
}

func (a *agent) setNoSleep(args protocol.NoSleepArgs) {
	a.noSleepMu.Lock()
	defer a.noSleepMu.Unlock()
	if !args.Enabled {
		a.noSleep = protocol.NoSleepStatus{}
		return
	}
	now := time.Now().UTC()
	a.noSleep = protocol.NoSleepStatus{Active: true, Until: args.Until, Display: args.Display, Lid: args.Lid, Since: &now}
}

// finishFake sends a fake command's output and result.
func (a *agent) finishFake(ctx context.Context, id string, start time.Time, out string, err error) {
	if err != nil {
		msg := err.Error()
		a.send(ctx, protocol.TypeCommandResult, protocol.CommandResult{CommandID: id, DurationMs: time.Since(start).Milliseconds(), Status: "failed", Error: &msg})
		return
	}
	a.send(ctx, protocol.TypeCommandOutput, protocol.CommandOutput{CommandID: id, Stream: "stdout", Seq: 0, Chunk: out})
	code := int64(0)
	a.send(ctx, protocol.TypeCommandResult, protocol.CommandResult{CommandID: id, ExitCode: &code, DurationMs: time.Since(start).Milliseconds(), Status: "succeeded"})
}

// autoRestartLocked fakes "start up after a power failure": Linux machines
// say the firmware decides (every third one is a Raspberry Pi that always
// starts); Macs can set it, every fourth is a laptop that can't.
func (a *agent) autoRestartLocked() *protocol.AutoRestartStatus {
	switch {
	case a.os() == protocol.OSLinux && len(a.hostname)%3 == 0:
		return &protocol.AutoRestartStatus{On: true, Reason: protocol.AutoRestartAlways}
	case a.os() == protocol.OSLinux:
		return &protocol.AutoRestartStatus{Reason: protocol.AutoRestartFirmware}
	case len(a.hostname)%4 == 0:
		return &protocol.AutoRestartStatus{Reason: protocol.AutoRestartNotSupported}
	}
	on := len(a.hostname)%2 == 0
	if a.autoRestart != nil {
		on = *a.autoRestart
	}
	return &protocol.AutoRestartStatus{Supported: true, On: on}
}

func (a *agent) setAutoRestart(on bool) error {
	a.noSleepMu.Lock()
	defer a.noSleepMu.Unlock()
	if st := a.autoRestartLocked(); !st.Supported {
		return errors.New("this machine can't change it (" + st.Reason + ")")
	}
	a.autoRestart = &on
	return nil
}
