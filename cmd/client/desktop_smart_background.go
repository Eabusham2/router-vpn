package main

import "router-vpn/internal/common"

// Transfer the HTTP transaction lifetime, keeping the same cancellation,
// device and connection owner. No detached context can adopt after Disconnect.
func (a *app) runSmartStrategyBackground(finish func()) (strategyResult, error) {
	return runSmartBackgroundWork(func(notify func(strategyResult)) (strategyResult, error) {
		runtime := smartStrategyRuntime{performance: true}
		runtime.first = func(a *app, p common.RouterProfile, result *strategyResult) (common.Mode, error) {
			winner, err := a.firstWorkingAuto("smart-auto", p, result)
			if err != nil {
				return common.Mode{}, err
			}
			if err := a.setStrategyWinner("smart-auto", winner); err != nil {
				return common.Mode{}, err
			}
			ready := *result
			ready.OK, ready.RuntimeMode = true, winner.ID
			notify(ready)
			return winner, nil
		}
		result, err := a.runSmartStrategyWith(runtime)
		if err != nil {
			sessionTrackerFor(a).strategyEvent("smart-optimization-stopped", "Background optimization stopped; connection status contains the current outcome")
		} else if !result.OptimizationUnavailable {
			sessionTrackerFor(a).strategyEvent("smart-optimization-complete", "SMART retained proven runtime "+result.RuntimeMode)
		}
		return result, err
	}, finish)
}
