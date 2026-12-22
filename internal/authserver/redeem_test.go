package authserver

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

// savingAnchor runs a hook once, from inside the save of the next token write.
type savingAnchor struct {
	generation uint64
	saving     func()
}

func (a *savingAnchor) Key() []byte        { return make([]byte, auth.AnchorKeySize) }
func (a *savingAnchor) Generation() uint64 { return a.generation }
func (a *savingAnchor) SetGeneration(generation uint64) error {
	a.generation = generation
	if saving := a.saving; saving != nil {
		a.saving = nil
		saving()
	}
	return nil
}

// TestCodeReplayedWhileItsTokensAreSaved presents a code a second time while
// the first redemption is still writing its tokens to the state file. The
// replay must revoke those tokens exactly as one arriving afterwards does.
func TestCodeReplayedWhileItsTokensAreSaved(t *testing.T) {
	f := newFixture(t)
	anchor := &savingAnchor{}
	f.tokens = auth.NewTokens(
		auth.WithClock(f.clock.Now),
		auth.WithStateFile(filepath.Join(t.TempDir(), "tokens.json"), anchor, func(err error) { t.Error(err) }),
	)
	f.server.tokens = f.tokens
	code := f.authorize(t)

	replayed := make(chan int, 1)
	anchor.saving = func() {
		go func() { replayed <- f.post(TokenPath, f.codeForm(code), false).Code }()
		// Long enough for the replay to reach the token endpoint mid-save.
		time.Sleep(50 * time.Millisecond)
	}
	first := f.redeem(t, f.codeForm(code))

	if status := <-replayed; status != http.StatusBadRequest {
		t.Fatalf("replay status = %d, want 400", status)
	}
	if f.live(t, first) {
		t.Error("the code was presented twice and the first redemption's tokens still work")
	}
}
