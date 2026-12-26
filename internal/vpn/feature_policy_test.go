package vpn

import (
	"errors"
	"testing"
	"time"

	"github.com/ProtonVPN/go-vpn-lib/localAgent"
)

func TestPolicyTermination(t *testing.T) {
	constants := localAgent.Constants()
	for _, reason := range []string{"hard", "soft", "policy"} {
		la := &LocalAgent{connectedCh: make(chan struct{}), errorCh: make(chan error, 1)}
		la.OnState(constants.StateSoftJailed)
		la.OnState(constants.StateConnected)
		if err := la.WaitConnected(time.Second); err != nil {
			t.Fatal(err)
		}
		switch reason {
		case "hard":
			la.OnState(constants.StateHardJailed)
		case "soft":
			la.OnState(constants.StateSoftJailed)
		case "policy":
			la.OnError(constants.ErrorCodePolicyViolationLowPlan, "remote text")
		}
		select {
		case err := <-la.errorCh:
			if !errors.Is(err, errFeaturePolicy) {
				t.Fatal(err)
			}
		default:
			t.Fatal("policy error not delivered")
		}
	}
}
