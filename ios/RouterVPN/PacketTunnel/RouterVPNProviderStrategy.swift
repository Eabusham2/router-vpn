import Foundation

struct RouterVPNStrategyAttempt: Sendable, Equatable {
    let epoch: String
    let candidate: RouterVPNStrategyCandidate
    let restoring: Bool
}

struct RouterVPNStrategyProof: Sendable {
    let nodeID: String
    let dns: Bool
    let publicExit: String
}

/// A value copied only from the successfully applied native settings epoch.
struct RouterVPNStrategyAppRoute: Sendable {
    let epoch: String
    let ipv4Addresses: [String], ipv6Addresses: [String]
    let excludedIPv4: [String], excludedIPv6: [String]
    let ipv4Default: Bool, ipv6Default: Bool
    let dnsDefault: Bool, dnsServers: [String]
    let proxy: Bool
    var object: [String: Any] {
        ["runtime_epoch": epoch, "ipv4_addresses": ipv4Addresses, "ipv6_addresses": ipv6Addresses,
         "excluded_ipv4": excludedIPv4, "excluded_ipv6": excludedIPv6,
         "ipv4_default": ipv4Default, "ipv6_default": ipv6Default,
         "dns_default": dnsDefault, "dns_servers": dnsServers, "proxy": proxy]
    }
}

/// The native driver serializes close/start operations. Every callback carries
/// the immutable epoch that owned it; no callback may adopt a newer runtime.
protocol RouterVPNStrategyDriver: AnyObject, Sendable {
    func replace(_ attempt: RouterVPNStrategyAttempt,
                 proving: @escaping @Sendable () -> Void,
                 completion: @escaping @Sendable (Result<RouterVPNStrategyProof, Error>) -> Void)
    func activate(_ attempt: RouterVPNStrategyAttempt, completion: @escaping @Sendable (Error?) -> Void)
    func protect(epoch: String)
    func measurementRoute(_ attempt: RouterVPNStrategyAttempt) -> RouterVPNStrategyAppRoute?
}

extension RouterVPNStrategyDriver {
    func measurementRoute(_ attempt: RouterVPNStrategyAttempt) -> RouterVPNStrategyAppRoute? { nil }
}

/// Foundation-only lifetime owner, executed by the same tests on Linux and
/// Apple. The lock protects state only: native close/start and callbacks always
/// run outside it, so a closing Go runtime cannot deadlock the strategy owner.
final class RouterVPNProviderStrategy: @unchecked Sendable {
    private enum Purpose { case initial, reduction, trial, selection, restoration, recovery, cancellation, previous }
    private enum Action { case replace(RouterVPNStrategyAttempt), activate(RouterVPNStrategyAttempt), protect(String) }
    private let lock = NSRecursiveLock()
    private let policy: RouterVPNStrategyPolicy
    private let driver: any RouterVPNStrategyDriver
    let providerSession = UUID().uuidString
    let bundleDigest: String
    private let nodeID: String
    private var plan: RouterVPNStrategyPlan
    private var epoch = UUID().uuidString
    private var phase = "starting"
    private var outcome = "pending"
    private var message = "Preparing a protected native strategy session."
    private var current: RouterVPNStrategyCandidate?
    private var proven: RouterVPNStrategyCandidate?
    private var exitObservation: (epoch: String, address: String)?
    private var lastGood: RouterVPNStrategyCandidate?
    private var previousGood: RouterVPNStrategyCandidate?
    private var purpose: Purpose = .initial
    private var remaining: [RouterVPNStrategyCandidate] = []
    private var visited = Set<String>()
    private var performanceVisited = Set<String>()
    private var seenRequests = Set<String>()
    private var attempts = 0
    private var recoveries = 0
    private var cancelling = false
    private var activating = false
    private var optimization = "none"
    private var observedGood = Set<String>()
    private var appMeasurementRoute: RouterVPNStrategyAppRoute?

    init(policy: RouterVPNStrategyPolicy, plan: RouterVPNStrategyPlan, bundleDigest: String,
         nodeID: String, driver: any RouterVPNStrategyDriver) throws {
        guard bundleDigest.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              nodeID.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw RouterVPNStrategyPolicy.error("Strategy ownership requires exact bundle and node identities.")
        }
        self.policy = policy; self.plan = plan; self.bundleDigest = bundleDigest
        self.nodeID = nodeID; self.driver = driver
        seenRequests.insert(plan.requestID)
        optimization = plan.kind == .smart ? "waiting" : "none"
    }

    func start() {
        lock.lock()
        guard phase == "starting" else { lock.unlock(); return }
        preparePlanLocked()
        let action = nextInitialLocked()
        lock.unlock()
        perform(action)
    }

    func isCurrent(_ candidateEpoch: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return epoch == candidateEpoch && phase != "stopped"
    }

    /// Short provider property/owner transactions only. Do not perform native
    /// operations or wait for NetworkExtension callbacks inside this body.
    @discardableResult
    func withCurrentEpoch(_ candidateEpoch: String, _ body: () -> Void) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard epoch == candidateEpoch, phase != "stopped" else { return false }
        body(); return true
    }

    var currentEpoch: String {
        lock.lock(); defer { lock.unlock() }; return epoch
    }

    private var busyLocked: Bool { ["starting", "trying", "proving", "restoring"].contains(phase) }

    func handle(_ data: Data) -> Data? {
        guard !data.isEmpty, data.count <= 8192,
              let request = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let operation = request["operation"] as? String else { return nil }
        if operation == "strategy-status" {
            lock.lock()
            let keys = Set(request.keys)
            if keys == ["operation", "bundle_digest"] {
                guard request["bundle_digest"] as? String == bundleDigest else { lock.unlock(); return nil }
            } else {
                guard keys == ["operation", "request_id"] || keys == ["operation", "request_id", "provider_session"],
                      request["request_id"] as? String == plan.requestID,
                      request["provider_session"] == nil || request["provider_session"] as? String == providerSession else { lock.unlock(); return nil }
            }
            lock.unlock()
            return refreshedStatus()
        }
        if operation == "strategy-cancel" {
            lock.lock()
            guard Set(request.keys) == ["operation", "request_id", "provider_session"],
                  request["request_id"] as? String == plan.requestID,
                  request["provider_session"] as? String == providerSession, phase != "stopped" else { lock.unlock(); return nil }
            let action = cancelLocked()
            let response = statusLocked()
            lock.unlock()
            perform(action)
            return response
        }
        if operation == "strategy-optimize" {
            guard Set(request.keys) == ["operation", "provider_session", "request_id", "bundle_digest", "runtime_epoch", "action", "raw"],
                  let command = request["action"] as? String, let raw = request["raw"] as? String else { return nil }
            lock.lock()
            guard request["provider_session"] as? String == providerSession,
                  request["request_id"] as? String == plan.requestID,
                  request["bundle_digest"] as? String == bundleDigest,
                  request["runtime_epoch"] as? String == epoch,
                  plan.kind == .smart, optimization == "ready", phase == "connected",
                  let proven, proven == current, !busyLocked, !activating, !cancelling else { lock.unlock(); return nil }
            let action: Action?
            switch command {
            case "trial":
                guard let candidate = plan.candidates.first(where: { $0.raw == raw }), !performanceVisited.contains(raw) else { lock.unlock(); return nil }
                performanceVisited.insert(raw); visited.insert(raw)
                action = attemptLocked(candidate, purpose: .trial)
            case "select":
                guard observedGood.contains(raw), let candidate = plan.candidates.first(where: { $0.raw == raw }) else { lock.unlock(); return nil }
                if candidate == proven { lastGood = proven; action = nil }
                else { action = attemptLocked(candidate, purpose: .selection) }
            case "retain":
                guard raw == proven.raw else { lock.unlock(); return nil }
                lastGood = proven; action = nil
            case "finish":
                guard raw == proven.raw, proven == lastGood else { lock.unlock(); return nil }
                optimization = "complete"; message = "SMART finished measured trials; the retained native runtime remains proved."
                action = nil
            case "unavailable":
                guard raw == proven.raw, proven == lastGood else { lock.unlock(); return nil }
                optimization = "complete"; message = "SMART retained the first proved runtime; routed App measurement is unavailable."
                action = nil
            case "legacy":
                guard raw == proven.raw else { lock.unlock(); return nil }
                optimization = "legacy"; lastGood = proven
                action = nextReductionLocked()
            default: lock.unlock(); return nil
            }
            let response = statusLocked()
            lock.unlock()
            perform(action)
            return response
        }
        if operation == "strategy-run" {
            guard Set(request.keys) == ["operation", "provider_session", "request_id", "strategy"],
                  let value = request["strategy"] as? [String: Any],
                  let next = try? policy.plan(value, initial: false) else { return nil }
            lock.lock()
            guard request["provider_session"] as? String == providerSession,
                  request["request_id"] as? String == plan.requestID,
                  !busyLocked, phase != "stopped", seenRequests.count < 128,
                  seenRequests.insert(next.requestID).inserted else { lock.unlock(); return nil }
            // Superseding a temporary SMART trial must not promote it into
            // rollback ownership merely because its native proof completed.
            if plan.kind == .smart, let retained = lastGood, let proven, proven != retained {
                previousGood = retained
            } else { previousGood = proven ?? lastGood }
            lastGood = previousGood
            plan = next; attempts = 0; recoveries = 0; cancelling = false
            preparePlanLocked()
            let action = nextInitialLocked()
            let response = statusLocked()
            lock.unlock()
            perform(action)
            return response
        }
        return nil
    }

    /// A path/MTU/padding lifetime boundary invalidates proof immediately. A
    /// fresh generation may re-prove the immutable last good configuration.
    func invalidate(epoch captured: String) {
        lock.lock()
        guard epoch == captured, phase != "stopped", phase != "blocked" else { lock.unlock(); return }
        let action: Action?
        if busyLocked {
            action = failedLocked()
        } else if let saved = lastGood, recoveries < 2 {
            recoveries += 1
            action = attemptLocked(saved, purpose: .recovery)
        } else {
            action = blockLocked("The native path lost proof; traffic remains protected until a new strategy succeeds.")
        }
        lock.unlock()
        perform(action)
    }

    func stop() {
        lock.lock()
        epoch = UUID().uuidString; phase = "stopped"; outcome = "blocked"
        proven = nil; current = nil; lastGood = nil; previousGood = nil; appMeasurementRoute = nil
        remaining = []; activating = false; optimization = plan.kind == .smart ? "cancelled" : "none"
        message = "The provider session has stopped."
        lock.unlock()
    }

    func teardownFailed(epoch captured: String) {
        lock.lock()
        guard epoch == captured, phase != "stopped" else { lock.unlock(); return }
        let action = blockLocked("Native teardown could not be verified. Traffic remains protected; no replacement runtime was started.")
        lock.unlock()
        perform(action)
    }

    private func preparePlanLocked() {
        remaining = plan.candidates
        // Statistics and remembered runtimes never reorder the first catalog attempt.
        visited = []; performanceVisited = []; proven = nil; outcome = "pending"; activating = false
        optimization = plan.kind == .smart ? "waiting" : "none"; observedGood = []
    }

    private func nextInitialLocked() -> Action? {
        guard !remaining.isEmpty else {
            if let saved = previousGood { return attemptLocked(saved, purpose: .previous) }
            return blockLocked("No captured candidate passed the node, DNS and public exit checks. Traffic remains protected.")
        }
        let candidate = remaining.removeFirst()
        visited.insert(candidate.raw)
        return attemptLocked(candidate, purpose: .initial)
    }

    private func attemptLocked(_ candidate: RouterVPNStrategyCandidate, purpose: Purpose) -> Action {
        guard attempts < 96 else { return blockLocked("The bounded strategy attempt budget was exhausted. Traffic remains protected.") }
        attempts += 1; epoch = UUID().uuidString; current = candidate; proven = nil; appMeasurementRoute = nil
        self.purpose = purpose; activating = false
        if plan.kind == .smart && optimization != "legacy" {
            optimization = purpose == .initial ? "waiting" : (purpose == .trial ? "trial" : "restoring")
        }
        let restoring = [.selection, .restoration, .recovery, .cancellation, .previous].contains(purpose)
        phase = restoring ? "restoring" : "trying"; outcome = "pending"
        message = restoring ? "Restoring and re-proving the captured last good runtime." : "Trying a captured native runtime while route protection remains active."
        return .replace(RouterVPNStrategyAttempt(epoch: epoch, candidate: candidate, restoring: restoring))
    }

    private func blockLocked(_ text: String) -> Action {
        epoch = UUID().uuidString; phase = "blocked"; outcome = "blocked"
        current = nil; proven = nil; activating = false; appMeasurementRoute = nil; message = text
        if plan.kind == .smart { optimization = "cancelled" }
        return .protect(epoch)
    }

    private func cancelLocked() -> Action? {
        if cancelling, phase == "restoring" { return nil }
        cancelling = true; remaining = []
        if let proven, !busyLocked, plan.kind != .smart || proven == lastGood {
            lastGood = proven; phase = "cancelled"; outcome = "cancelled"
            message = "Strategy cancelled; the proven native runtime remains protected."
            if plan.kind == .smart { optimization = "cancelled" }
            return nil
        }
        if let saved = lastGood { return attemptLocked(saved, purpose: .cancellation) }
        let action = blockLocked("Strategy cancelled before a candidate was proved. Traffic remains protected.")
        phase = "cancelled"; outcome = "cancelled"
        return action
    }

    private func nextReductionLocked() -> Action? {
        guard let best = lastGood else { return blockLocked("SMART lost its captured last good runtime. Traffic remains protected.") }
        for raw in RouterVPNStrategyPolicy.simplify[best.raw] ?? [] where !visited.contains(raw) {
            visited.insert(raw)
            guard let candidate = plan.candidates.first(where: { $0.raw == raw }) else { continue }
            return attemptLocked(candidate, purpose: .reduction)
        }
        if optimization == "legacy", phase == "connected", proven == best, current == best, !activating {
            // The first path is already active. A WG/no-edge legacy fallback
            // must not publish stale proof in a synthetic proving transition.
            optimization = "complete"; outcome = "success"
            message = "SMART retained the proved runtime; no compatible reduction remains."
            return nil
        }
        return activationLocked(best)
    }

    private func activationLocked(_ candidate: RouterVPNStrategyCandidate) -> Action {
        current = candidate; phase = "proving"; activating = true
        message = "Activating only the proved runtime's MTU and forwarding owners."
        return .activate(RouterVPNStrategyAttempt(epoch: epoch, candidate: candidate,
            restoring: [.selection, .restoration, .recovery, .cancellation, .previous].contains(purpose)))
    }

    private func failedLocked() -> Action? {
        activating = false; proven = nil
        switch purpose {
        case .initial: return nextInitialLocked()
        case .reduction, .trial, .selection:
            guard let saved = lastGood else { return blockLocked("SMART's candidate failed without a restorable proven runtime.") }
            return attemptLocked(saved, purpose: .restoration)
        case .restoration, .recovery, .cancellation, .previous:
            return blockLocked("The captured last good runtime could not be re-proved. Traffic remains protected.")
        }
    }

    private func proved(_ attempt: RouterVPNStrategyAttempt, _ result: Result<RouterVPNStrategyProof, Error>) {
        lock.lock()
        guard epoch == attempt.epoch, current == attempt.candidate, busyLocked, !activating else { lock.unlock(); return }
        let action: Action?
        switch result {
        case .failure: action = failedLocked()
        case .success(let proof):
            if proof.nodeID != nodeID || !proof.dns || !IOSPairedExit.accepts(proof.publicExit) {
                action = failedLocked()
            } else {
                exitObservation = (attempt.epoch, proof.publicExit)
                if plan.kind == .smart { observedGood.insert(attempt.candidate.raw) }
                if ![Purpose.trial, .selection].contains(purpose) { lastGood = attempt.candidate }
                if plan.kind == .smart && optimization == "legacy" &&
                    !cancelling && ![Purpose.recovery, .cancellation, .previous].contains(purpose) {
                    action = nextReductionLocked()
                } else {
                    // Initial SMART becomes usable before any App-owned HTTP measurement.
                    action = activationLocked(attempt.candidate)
                }
            }
        }
        lock.unlock()
        perform(action)
    }

    private func activated(_ attempt: RouterVPNStrategyAttempt, error: Error?) {
        let route = error == nil ? driver.measurementRoute(attempt) : nil
        lock.lock()
        guard epoch == attempt.epoch, current == attempt.candidate, activating else { lock.unlock(); return }
        let action: Action?
        if error != nil || exitObservation?.epoch != attempt.epoch {
            action = failedLocked()
        } else {
            activating = false; proven = attempt.candidate
            appMeasurementRoute = route?.epoch == attempt.epoch ? route : nil
            if purpose != .trial { lastGood = attempt.candidate }
            if plan.kind == .smart, purpose == .initial { performanceVisited = [attempt.candidate.raw] }
            phase = cancelling ? "cancelled" : "connected"
            let restored = purpose == .previous || (plan.kind == .smart && purpose == .restoration)
            outcome = cancelling ? "cancelled" : (restored ? "restored" : "success")
            if plan.kind == .smart {
                optimization = cancelling ? "cancelled" : (optimization == "legacy" || purpose == .previous ? "complete" : "ready")
            }
            message = cancelling ? "Strategy cancelled. The restored runtime passed the node, DNS and public exit checks."
                : (purpose == .previous ? "The requested candidates failed. The previous runtime passed fresh node, DNS and public exit checks."
                    : "The selected runtime verified the paired node, DNS and public exit.")
            if plan.kind == .smart, purpose == .trial {
                let capturedEpoch = epoch, request = plan.requestID
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 60) { [weak self] in
                    self?.expireUnretainedTrial(epoch: capturedEpoch, request: request)
                }
            }
            action = nil
        }
        lock.unlock()
        perform(action)
    }

    /// App suspension/death cannot leave an unretained measured trial forever.
    /// This only re-proves the provider-owned winner; it makes no HTTP probe.
    private func expireUnretainedTrial(epoch captured: String, request: String) {
        lock.lock()
        guard epoch == captured, plan.requestID == request, plan.kind == .smart,
              optimization == "ready", phase == "connected", !busyLocked, !activating,
              let proven, let saved = lastGood, proven != saved else { lock.unlock(); return }
        message = "SMART trial ownership expired; re-proving the retained native winner."
        let action = attemptLocked(saved, purpose: .restoration)
        lock.unlock()
        perform(action)
    }

    private func perform(_ action: Action?) {
        switch action {
        case .replace(let attempt):
            driver.replace(attempt, proving: { [weak self] in
                guard let self else { return }
                self.lock.lock(); defer { self.lock.unlock() }
                guard self.epoch == attempt.epoch, self.current == attempt.candidate, self.busyLocked, !self.activating else { return }
                if !attempt.restoring { self.phase = "proving" }
                self.message = "Checking the paired node, selected DNS and public exit through this runtime."
            }, completion: { [weak self] result in self?.proved(attempt, result) })
        case .activate(let attempt): driver.activate(attempt) { [weak self] error in self?.activated(attempt, error: error) }
        case .protect(let epoch): driver.protect(epoch: epoch)
        case nil: break
        }
    }

    private func refreshedStatus() -> Data? {
        lock.lock()
        let captured = proven == current ? proven.map { RouterVPNStrategyAttempt(epoch: epoch, candidate: $0, restoring: false) } : nil
        lock.unlock()
        // Native metadata locks are never taken while holding the strategy lock.
        let route = captured.flatMap { driver.measurementRoute($0) }
        lock.lock(); defer { lock.unlock() }
        if let captured, epoch == captured.epoch, proven == captured.candidate {
            appMeasurementRoute = route?.epoch == captured.epoch ? route : nil
        }
        return statusLocked()
    }

    private func statusLocked() -> Data? {
        let route: Any
        if proven != nil, let captured = appMeasurementRoute { route = captured.object } else { route = NSNull() }
        let status: [String: Any] = [
            "version": 2, "provider_session": providerSession, "runtime_epoch": epoch,
            "request_id": plan.requestID, "bundle_digest": bundleDigest, "kind": plan.kind.rawValue,
            "phase": phase, "outcome": outcome, "current_raw": current?.raw ?? "", "current_logical": current?.logical ?? "",
            "proven_raw": proven?.raw ?? "", "proven_logical": proven?.logical ?? "", "engine": "libbox",
            "node_proven": proven != nil, "dns_proven": proven != nil,
            "public_exit_ip": proven != nil && exitObservation?.epoch == epoch ? exitObservation?.address ?? "" : "",
            "attempt": attempts, "candidate_count": plan.candidates.count, "message": String(message.prefix(512)),
            "optimization_phase": optimization,
            "app_measurement_route": route,
            "reduction_candidates": (plan.kind == .smart && proven == current ? (RouterVPNStrategyPolicy.simplify[current?.raw ?? ""] ?? []).compactMap { raw in
                plan.candidates.first(where: { $0.raw == raw }).map { ["raw": $0.raw, "logical": $0.logical] }
            } : [])
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: status, options: [.sortedKeys]), data.count <= 8192 else { return nil }
        return data
    }
}
