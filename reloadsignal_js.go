package main

import "os"

// notifyReload relays nothing, since nothing can signal a WASM instance.
func notifyReload(chan<- os.Signal) {}
