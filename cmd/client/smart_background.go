package main

import "sync"

type smartStrategyReply struct {
	result strategyResult
	err    error
}

func runSmartBackgroundWork(run func(func(strategyResult)) (strategyResult, error), finish func()) (strategyResult, error) {
	first := make(chan smartStrategyReply, 1)
	done := make(chan smartStrategyReply, 1)
	var once sync.Once
	notify := func(result strategyResult) {
		once.Do(func() {
			// The worker continues appending after the first HTTP reply.
			result.Attempts = append([]strategyAttempt(nil), result.Attempts...)
			result.Optimizing = true
			first <- smartStrategyReply{result: result}
		})
	}
	go func() {
		result, err := func() (strategyResult, error) {
			defer finish()
			return run(notify)
		}()
		done <- smartStrategyReply{result: result, err: err}
	}()
	select {
	case reply := <-first:
		return reply.result, reply.err
	case reply := <-done:
		return reply.result, reply.err
	}
}
