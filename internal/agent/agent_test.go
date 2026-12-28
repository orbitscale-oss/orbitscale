package agent

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestSleepReturnsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if sleep(ctx, time.Hour) {
		t.Fatal("sleep reported completion for a cancelled context")
	}
}

func TestSleepCompletesAfterDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done := make(chan bool, 1)
		go func() { done <- sleep(t.Context(), time.Hour) }()
		synctest.Sleep(time.Hour)
		select {
		case ok := <-done:
			if !ok {
				t.Fatal("sleep did not complete after duration")
			}
		default:
			t.Fatal("sleep did not return after duration")
		}
	})
}
