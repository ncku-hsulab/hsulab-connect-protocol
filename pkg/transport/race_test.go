package transport

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestRaceAttemptBudgets(t *testing.T) {
	for _, tc := range []struct {
		name    string
		win     Kind
		delay   time.Duration
		elapsed time.Duration
	}{
		{"slow tunnel", KindWSTunnel, 4 * time.Second, 3*RaceStagger + 4*time.Second},
		{"fast QUIC", KindQUIC, 0, 0},
		{"fast TCP", KindTCP, 0, RaceStagger},
		{"all fail", "", 0, 3*RaceStagger + WebSocketRaceBudget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				c := &Client{}
				res, err := c.race(context.Background(), defaultOrder, func(ctx context.Context, kind Kind) (carrier, error) {
					budget := RaceBudget
					if kind == KindWS || kind == KindWSTunnel {
						budget = WebSocketRaceBudget
					}
					if deadline, _ := ctx.Deadline(); time.Until(deadline) != budget {
						t.Errorf("%s budget = %v, want %v", kind, time.Until(deadline), budget)
					}
					switch {
					case kind == tc.win:
						if !sleepCtx(ctx, tc.delay) {
							return nil, ctx.Err()
						}
						return nil, nil
					case tc.win == KindWSTunnel:
						return nil, errors.New("unavailable")
					default:
						<-ctx.Done()
						return nil, ctx.Err()
					}
				})
				if tc.win == "" {
					if !errors.Is(err, ErrNoTransport) {
						t.Fatalf("race error = %v", err)
					}
				} else if err != nil || res.kind != tc.win {
					t.Fatalf("race winner = %q, error = %v", res.kind, err)
				}
				if got := time.Since(start); got != tc.elapsed {
					t.Fatalf("race took %v, want %v", got, tc.elapsed)
				}
			})
		})
	}
}
