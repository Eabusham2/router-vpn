import Foundation
import Security

struct IOSSpeedLabDuration: Hashable, Sendable {
    enum Mode: String, CaseIterable, Identifiable, Sendable {
        case auto
        case custom
        var id: String { rawValue }
    }

    let mode: Mode
    let minSeconds: Double
    let maxSeconds: Double

    static let automatic = IOSSpeedLabDuration(mode: .auto, minSeconds: 4, maxSeconds: 12)

    static func normalized(mode: Mode, minSeconds: Double, maxSeconds: Double) throws -> IOSSpeedLabDuration {
        if mode == .auto { return .automatic }
        guard minSeconds.isFinite, maxSeconds.isFinite,
              minSeconds >= 1, minSeconds <= 60,
              maxSeconds >= 1, maxSeconds <= 60,
              maxSeconds >= minSeconds else {
            throw NSError(domain: "RouterVPN.SpeedLab", code: 1, userInfo: [NSLocalizedDescriptionKey: "Custom Speed Lab time must satisfy 1s ≤ min ≤ max ≤ 60s."])
        }
        return IOSSpeedLabDuration(mode: .custom, minSeconds: minSeconds, maxSeconds: maxSeconds)
    }
}

struct IOSSpeedLabLatencyStats: Hashable, Sendable {
    let samples: Int
    let failed: Int
    let minMs: Double
    let medianMs: Double
    let averageMs: Double
    let p90Ms: Double
    let maxMs: Double
    let jitterMs: Double
}

struct IOSSpeedLabDirectionResult: Hashable, Sendable {
    let direction: String
    let mbps: Double
    let bytes: Int64
    let seconds: Double
    let rounds: Int
    let loadedLatency: IOSSpeedLabLatencyStats
    let bufferbloatMs: Double
    let stoppedStable: Bool
}

struct IOSSpeedLabMeasurement: Hashable, Sendable {
    let provider: String
    let duration: IOSSpeedLabDuration
    let idle: IOSSpeedLabLatencyStats
    let download: IOSSpeedLabDirectionResult
    let upload: IOSSpeedLabDirectionResult
    let startedAt: Date
    let finishedAt: Date

    var compactSummary: String {
        String(
            format: "Idle %.1f ms  •  ↓ %.1f Mbps / %.1f ms loaded  •  ↑ %.1f Mbps / %.1f ms loaded",
            idle.medianMs,
            download.mbps, download.loadedLatency.medianMs,
            upload.mbps, upload.loadedLatency.medianMs
        )
    }

    var detailedSummary: String {
        [
            "AI-Board-VPN Speed Lab",
            compactSummary,
            String(format: "Idle: min %.1f • median %.1f • avg %.1f • p90 %.1f • max %.1f • jitter %.1f ms", idle.minMs, idle.medianMs, idle.averageMs, idle.p90Ms, idle.maxMs, idle.jitterMs),
            String(format: "Download: %.1f Mbps • loaded %.1f ms • +%.1f ms bufferbloat • %.1f s • %d rounds", download.mbps, download.loadedLatency.medianMs, download.bufferbloatMs, download.seconds, download.rounds),
            String(format: "Upload: %.1f Mbps • loaded %.1f ms • +%.1f ms bufferbloat • %.1f s • %d rounds", upload.mbps, upload.loadedLatency.medianMs, upload.bufferbloatMs, upload.seconds, upload.rounds),
            "Provider: \(provider)"
        ].joined(separator: "\n")
    }
}

// One shared HTTP policy for idle, download-load and upload-load requests.
// Refuse redirects before URLSession can contact a different endpoint or replay
// an upload. Response validation alone is too late to enforce that boundary.
final class IOSSpeedLabHTTP: NSObject, URLSessionTaskDelegate {
    private static let redirectGuard = IOSSpeedLabHTTP()
    private static let providerHost = "speed.cloudflare.com"
    private let route: IOSSpeedLabRouteAdmission?
    private let receipt = IOSSpeedLabRouteReceipt()
    private let routeToken: UUID?

    private init(admission: IOSSpeedLabRouteAdmission? = nil) {
        route = admission; routeToken = admission?.monitor.opened(); super.init()
    }

    func urlSession(_ session: URLSession, didBecomeInvalidWithError error: Error?) {
        if let route, let routeToken {
            // This also runs when the async request threw before requireRoute.
            // An unobserved/invalid route cannot become ordinary timing fallback.
            if !receipt.retirementAccepted { route.monitor.reject() }
            route.monitor.closed(routeToken)
        }
    }

    static func makeSession(timeout: TimeInterval, userAgent: String = "RouterVPN-SpeedLab/1") -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.httpAdditionalHeaders = ["User-Agent": userAgent, "Cache-Control": "no-store", "Accept-Encoding": "identity"]
        let delegate = IOSSpeedLabRouteContext.admission.map { IOSSpeedLabHTTP(admission: $0) } ?? redirectGuard
        if IOSSpeedLabRouteContext.admission != nil { config.multipathServiceType = .none }
        return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        guard let route else { return }
        let accepted = !metrics.transactionMetrics.isEmpty && metrics.transactionMetrics.allSatisfy { value in
            value.resourceFetchType == .networkLoad && value.request.url?.scheme?.lowercased() == "https" &&
            value.request.url?.host?.lowercased() == Self.providerHost &&
            route.accepts(local: value.localAddress, remote: value.remoteAddress, proxy: value.isProxyConnection)
        }
        receipt.finish(accepted)
    }

    static func requireRoute(_ session: URLSession) async throws {
        guard let captured = IOSSpeedLabRouteContext.admission else { return }
        guard let delegate = session.delegate as? IOSSpeedLabHTTP,
              delegate.route?.route == captured.route, delegate.route?.monitor === captured.monitor else {
            captured.monitor.reject(); throw IOSSpeedLabRouteMonitor.failure()
        }
        do { try await delegate.receipt.wait(); try Task.checkCancellation() }
        catch is CancellationError { throw CancellationError() }
        catch {
            if Task.isCancelled { throw CancellationError() }
            captured.monitor.reject(); throw IOSSpeedLabRouteMonitor.failure()
        }
    }

    private static func cancelledRequest(_ session: URLSession) {
        if Task.isCancelled, let delegate = session.delegate as? IOSSpeedLabHTTP, delegate.route != nil {
            delegate.receipt.cancelledWithoutValue()
        }
    }

    struct Completed {
        let data: Data
        let response: URLResponse
        let finished: ContinuousClock.Instant
        let loadToken: UInt64?
    }

    static func data(_ session: URLSession, for request: URLRequest, bulk: Bool = false) async throws -> Completed {
        let monitor = IOSSpeedLabRouteContext.admission?.monitor
        var loading = bulk && monitor != nil
        if loading { monitor?.transferStarted() }
        do {
            let (data, response) = try await session.data(for: request)
            let completed = Completed(data: data, response: response, finished: .now, loadToken: monitor?.loadToken)
            if loading { monitor?.transferEnded(); loading = false }
            try await requireRoute(session)
            return completed
        } catch {
            if loading { monitor?.transferEnded() }
            cancelledRequest(session); throw error
        }
    }

    static func upload(_ session: URLSession, for request: URLRequest, from body: Data) async throws -> Completed {
        let monitor = IOSSpeedLabRouteContext.admission?.monitor
        var loading = monitor != nil
        if loading { monitor?.transferStarted() }
        do {
            let (data, response) = try await session.upload(for: request, from: body)
            let completed = Completed(data: data, response: response, finished: .now, loadToken: monitor?.loadToken)
            if loading { monitor?.transferEnded(); loading = false }
            try await requireRoute(session)
            return completed
        } catch {
            if loading { monitor?.transferEnded() }
            cancelledRequest(session); throw error
        }
    }

    static func validate(_ response: URLResponse, expectedBytes: Int? = nil) throws -> HTTPURLResponse {
        guard let http = response as? HTTPURLResponse,
              (200..<300).contains(http.statusCode),
              http.statusCode != 206,
              let url = http.url,
              url.scheme?.lowercased() == "https",
              url.host?.lowercased() == providerHost,
              url.port == nil || url.port == 443,
              url.user == nil, url.password == nil, url.fragment == nil,
              url.path == (expectedBytes == nil ? "/__up" : "/__down"),
              http.value(forHTTPHeaderField: "Content-Range") == nil else {
            throw URLError(.badServerResponse)
        }
        let encoding = http.value(forHTTPHeaderField: "Content-Encoding")?
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? "identity"
        guard encoding.isEmpty || encoding == "identity" else {
            throw NSError(domain: "RouterVPN.SpeedLab", code: 6, userInfo: [NSLocalizedDescriptionKey: "Speed Lab refuses compressed transfer data because it cannot represent the measured wire bytes."])
        }
        if let length = http.value(forHTTPHeaderField: "Content-Length") {
            let value = length.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty, value.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                  let parsed = Int(value), parsed >= 0,
                  expectedBytes == nil || parsed == expectedBytes else {
                throw NSError(domain: "RouterVPN.SpeedLab", code: 2, userInfo: [NSLocalizedDescriptionKey: "Speed Lab provider returned an invalid or unexpected Content-Length."])
            }
        }
        return http
    }
}

enum IOSSpeedLabEngine {
    private static let downloadURL = URL(string: "https://speed.cloudflare.com/__down")!
    private static let uploadURL = URL(string: "https://speed.cloudflare.com/__up")!

    static func run(duration requested: IOSSpeedLabDuration) async throws -> IOSSpeedLabMeasurement {
        let duration = try IOSSpeedLabDuration.normalized(mode: requested.mode, minSeconds: requested.minSeconds, maxSeconds: requested.maxSeconds)
        let started = Date()
        let idle = try await measureIdleLatency()
        try Task.checkCancellation()
        let download = try await measureDirection("download", duration: duration, idleMedian: idle.medianMs)
        try Task.checkCancellation()
        let upload = try await measureDirection("upload", duration: duration, idleMedian: idle.medianMs)
        try Task.checkCancellation()
        return IOSSpeedLabMeasurement(
            provider: "Cloudflare Speed Test edge (built-in AI-Board-VPN Speed Lab)",
            duration: duration,
            idle: idle,
            download: download,
            upload: upload,
            startedAt: started,
            finishedAt: Date()
        )
    }

    private enum LoadWindow: Error { case changed }
    private static func probeOnce(requiredLoad: UInt64? = nil) async throws -> Double {
        var components = URLComponents(url: downloadURL, resolvingAgainstBaseURL: false)!
        components.queryItems = [
            URLQueryItem(name: "bytes", value: "1"),
            URLQueryItem(name: "r", value: String(DispatchTime.now().uptimeNanoseconds))
        ]
        guard let url = components.url else { throw URLError(.badURL) }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 2.5)
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        let session = IOSSpeedLabHTTP.makeSession(timeout: 2.5)
        defer { session.invalidateAndCancel() }
        let started = ContinuousClock.now
        let completed = try await IOSSpeedLabHTTP.data(session, for: request)
        _ = try IOSSpeedLabHTTP.validate(completed.response, expectedBytes: 1)
        guard completed.data.count == 1 else { throw URLError(.cannotParseResponse) }
        if let requiredLoad, completed.loadToken != requiredLoad { throw LoadWindow.changed }
        return round3(elapsedSeconds(since: started, until: completed.finished) * 1000)
    }

    private static func measureIdleLatency() async throws -> IOSSpeedLabLatencyStats {
        var values: [Double] = []
        var failed = 0
        for index in 0..<10 {
            try Task.checkCancellation()
            do { values.append(try await probeOnce()) }
            catch is CancellationError { throw CancellationError() }
            catch { failed += 1 }
            if index != 9 { try? await Task.sleep(for: .milliseconds(60)) }
        }
        guard values.count >= 3 else {
            throw NSError(domain: "RouterVPN.SpeedLab", code: 3, userInfo: [NSLocalizedDescriptionKey: "Too few idle-latency probes succeeded."])
        }
        return stats(values, failed: failed)
    }

    private static func loadedLatencyTask() -> Task<IOSSpeedLabLatencyStats, Error> {
        Task {
            var values: [Double] = []
            var failed = 0
            while !Task.isCancelled {
                let requiredLoad: UInt64?
                if let monitor = IOSSpeedLabRouteContext.admission?.monitor {
                    guard let token = monitor.loadToken else { try? await Task.sleep(for: .milliseconds(20)); continue }
                    requiredLoad = token
                } else { requiredLoad = nil }
                do { values.append(try await probeOnce(requiredLoad: requiredLoad)) }
                catch LoadWindow.changed { continue }
                catch is CancellationError { break }
                catch { if !Task.isCancelled { failed += 1 } }
                if Task.isCancelled { break }
                try? await Task.sleep(for: .milliseconds(110))
            }
            guard values.count >= 2 else {
                throw NSError(domain: "RouterVPN.SpeedLab", code: 4, userInfo: [NSLocalizedDescriptionKey: "Too few loaded-latency probes succeeded."])
            }
            return stats(values, failed: failed)
        }
    }

    private static func measureDirection(_ direction: String, duration: IOSSpeedLabDuration, idleMedian: Double) async throws -> IOSSpeedLabDirectionResult {
        guard direction == "download" || direction == "upload" else { throw URLError(.unsupportedURL) }
        let minSeconds = duration.minSeconds
        let maxSeconds = duration.maxSeconds
        let loadedTask = loadedLatencyTask()
        var totalBytes: Int64 = 0
        var transferSeconds = 0.0
        var rates: [Double] = []
        var stoppedStable = false
        let started = ContinuousClock.now
        do {
            while elapsedSeconds(since: started) < maxSeconds {
                try Task.checkCancellation()
                let previous = rates.last ?? 0
                let bytes = roundBytes(previousMbps: previous)
                let round = try await parallelRound(direction: direction, bytes: bytes, streams: streamCount(previousMbps: previous))
                guard round.0 > 0, round.1 > 0 else { throw URLError(.zeroByteResource) }
                totalBytes += round.0
                transferSeconds += round.1
                rates.append(Double(round.0 * 8) / 1_000_000 / round.1)
                if elapsedSeconds(since: started) >= minSeconds && stable(rates) {
                    stoppedStable = true
                    break
                }
            }
            loadedTask.cancel()
            let loaded = try await loadedTask.value
            guard totalBytes > 0, transferSeconds > 0 else { throw URLError(.zeroByteResource) }
            let mbps = Double(totalBytes * 8) / 1_000_000 / transferSeconds
            return IOSSpeedLabDirectionResult(
                direction: direction,
                mbps: round3(mbps),
                bytes: totalBytes,
                seconds: round3(elapsedSeconds(since: started)),
                rounds: rates.count,
                loadedLatency: loaded,
                bufferbloatMs: round3(max(0, loaded.medianMs - idleMedian)),
                stoppedStable: stoppedStable
            )
        } catch {
            loadedTask.cancel()
            _ = try? await loadedTask.value
            throw error
        }
    }

    private struct Transfer: Sendable {
        let bytes: Int64
        let started: ContinuousClock.Instant
        let finished: ContinuousClock.Instant
    }

    private static func parallelRound(direction: String, bytes: Int, streams requestedStreams: Int) async throws -> (Int64, Double) {
        let streams = min(max(requestedStreams, 1), 4)
        let total = max(bytes, streams)
        let base = total / streams
        let remainder = total % streams
        var transferred: Int64 = 0
        var first: ContinuousClock.Instant?, last: ContinuousClock.Instant?
        try await withThrowingTaskGroup(of: Transfer.self) { group in
            for index in 0..<streams {
                let part = base + (index < remainder ? 1 : 0)
                group.addTask {
                    try Task.checkCancellation()
                    if direction == "download" {
                        return try await downloadRound(bytes: part)
                    }
                    return try await uploadRound(bytes: part)
                }
            }
            do {
                for try await value in group {
                    transferred += value.bytes
                    first = first.map { min($0, value.started) } ?? value.started
                    last = last.map { max($0, value.finished) } ?? value.finished
                }
            } catch {
                group.cancelAll()
                throw error
            }
        }
        guard transferred == Int64(total), let first, let last else {
            throw NSError(domain: "RouterVPN.SpeedLab", code: 5, userInfo: [NSLocalizedDescriptionKey: "Parallel \(direction) transfer returned \(transferred) bytes, expected \(total)."])
        }
        return (transferred, max(0.000001, elapsedSeconds(since: first, until: last)))
    }

    private static func downloadRound(bytes: Int) async throws -> Transfer {
        var components = URLComponents(url: downloadURL, resolvingAgainstBaseURL: false)!
        components.queryItems = [
            URLQueryItem(name: "bytes", value: String(bytes)),
            URLQueryItem(name: "r", value: String(DispatchTime.now().uptimeNanoseconds))
        ]
        guard let url = components.url else { throw URLError(.badURL) }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 20)
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        let session = IOSSpeedLabHTTP.makeSession(timeout: 20)
        defer { session.invalidateAndCancel() }
        let started = ContinuousClock.now
        let completed = try await IOSSpeedLabHTTP.data(session, for: request, bulk: true)
        _ = try IOSSpeedLabHTTP.validate(completed.response, expectedBytes: bytes)
        guard completed.data.count == bytes else { throw URLError(.cannotParseResponse) }
        return Transfer(bytes: Int64(completed.data.count), started: started, finished: completed.finished)
    }

    private static func uploadRound(bytes: Int) async throws -> Transfer {
        var payload = Data(count: bytes)
        let randomStatus: Int32 = payload.withUnsafeMutableBytes { raw in
            guard let address = raw.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, raw.count, address)
        }
        guard randomStatus == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(randomStatus), userInfo: [NSLocalizedDescriptionKey: "Speed Lab could not prepare an incompressible upload payload."])
        }
        var request = URLRequest(url: uploadURL, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        let session = IOSSpeedLabHTTP.makeSession(timeout: 20)
        defer { session.invalidateAndCancel() }
        let started = ContinuousClock.now
        let completed = try await IOSSpeedLabHTTP.upload(session, for: request, from: payload)
        _ = try IOSSpeedLabHTTP.validate(completed.response)
        return Transfer(bytes: Int64(bytes), started: started, finished: completed.finished)
    }

    private static func roundBytes(previousMbps: Double) -> Int {
        guard previousMbps > 0 else { return 8 << 20 }
        let target = Int(previousMbps * 1_000_000 / 8 * 0.70)
        return min(max(target, 1 << 20), 32 << 20)
    }

    private static func streamCount(previousMbps: Double) -> Int {
        if previousMbps >= 250 { return 4 }
        if previousMbps >= 80 { return 2 }
        return 1
    }

    private static func stable(_ rates: [Double]) -> Bool {
        guard rates.count >= 3 else { return false }
        let values = Array(rates.suffix(3))
        let mean = values.reduce(0, +) / Double(values.count)
        guard mean > 0, let low = values.min(), let high = values.max() else { return false }
        return (high - low) / mean <= 0.04
    }

    private static func stats(_ input: [Double], failed: Int) -> IOSSpeedLabLatencyStats {
        let values = input.sorted()
        let mean = values.reduce(0, +) / Double(values.count)
        let variance = values.reduce(0) { partial, value in let delta = value - mean; return partial + delta * delta } / Double(values.count)
        return IOSSpeedLabLatencyStats(
            samples: values.count,
            failed: failed,
            minMs: round3(values.first ?? 0),
            medianMs: round3(percentile(values, 0.50)),
            averageMs: round3(mean),
            p90Ms: round3(percentile(values, 0.90)),
            maxMs: round3(values.last ?? 0),
            jitterMs: round3(sqrt(variance))
        )
    }

    private static func percentile(_ values: [Double], _ p: Double) -> Double {
        guard values.count > 1 else { return values.first ?? 0 }
        let position = p * Double(values.count - 1)
        let low = Int(floor(position)), high = Int(ceil(position))
        if low == high { return values[low] }
        let fraction = position - Double(low)
        return values[low] * (1 - fraction) + values[high] * fraction
    }

    private static func elapsedSeconds(since start: ContinuousClock.Instant, until end: ContinuousClock.Instant? = nil) -> Double {
        let components = start.duration(to: end ?? .now).components
        return Double(components.seconds) + Double(components.attoseconds) / 1_000_000_000_000_000_000
    }

    private static func round3(_ value: Double) -> Double { (value * 1000).rounded() / 1000 }
}
