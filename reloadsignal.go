//go:build !js

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// notifyReload relays the signal that asks for a reload to c.
func notifyReload(c chan<- os.Signal) { signal.Notify(c, syscall.SIGHUP) }
