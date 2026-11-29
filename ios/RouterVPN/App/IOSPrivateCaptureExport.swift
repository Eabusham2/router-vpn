import Foundation
import Libbox
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import Darwin

/// Exports the original private source, never the native compiler's member envelope.
@MainActor
enum IOSPrivateCaptureExport {
    static let maximumBytes = 40 * 1024 * 1024
    static let defaultFilename = "RouterVPN-private-capture.json"

    enum Failure: Error {
        case source, destination, incomplete, savedUnconfirmed, cancelled
        var message: String {
            switch self {
            case .source:
                return "The original saved node or connection state changed. Reopen the node to export its private capture."
            case .destination:
                return "Choose a writable folder and a new JSON filename. Existing files are never replaced."
            case .incomplete:
                return "The private capture was not saved completely. Check the selected folder for an unfinished file."
            case .savedUnconfirmed:
                return "The private capture was saved, but final cleanup could not be confirmed. Check the selected folder."
            case .cancelled:
                return "Private capture export cancelled."
            }
        }
    }

    fileprivate struct Original {
        let records: [String: Data]
        let revision: UInt64
        let stamp: IOSCandidateCatalogPublication.Stamp
    }

    @MainActor
    final class Prepared {
        let nodeName: String
        private let store: IOSNodeBundleStore
        private var original: Original?
        private var payload: Data?
        private var coordinator: NSFileCoordinator?
        private var intent: NSFileAccessIntent?
        private var folder: URL?
        private var completion: ((Result<Void, Failure>) -> Void)?
        private var allowed: (() -> Bool)?
        private var started = false
        private var cancelled = false
        private var accessorExecuting = false

        fileprivate init(store: IOSNodeBundleStore, original: Original, payload: Data, nodeName: String) {
            self.store = store
            self.original = original
            self.payload = payload
            self.nodeName = nodeName
        }

        func cancel() {
            cancelled = true
            coordinator?.cancel()
            discardSource()
            // Cancel and the non-suspending accessor share MainActor. Before
            // the accessor starts, no descriptor or private write exists. Do
            // not depend on Foundation delivering a cancelled accessor to
            // balance this grant. Keep the original coordinator/intent until
            // its callback/owner retirement; a late callback sees this tombstone.
            if !accessorExecuting {
                let callback = completion
                completion = nil
                allowed = nil
                releaseFolderScope()
                callback?(.failure(.cancelled))
            }
        }

        private func releaseFolderScope() {
            let granted = folder
            folder = nil
            granted?.stopAccessingSecurityScopedResource()
        }

        private func discardSource() {
            if payload != nil { payload!.resetBytes(in: 0..<payload!.count) }
            payload = nil
            original = nil
        }

        private func finish(_ result: Result<Void, Failure>) {
            let callback = completion
            completion = nil
            allowed = nil
            coordinator = nil
            intent = nil
            releaseFolderScope()
            discardSource()
            callback?(result)
        }

        /// The picker selects only a directory. No private file exists until
        /// this explicit Save obtains coordinated access and rechecks the source.
        func save(in folder: URL, filename: String, allowed: @escaping () -> Bool,
                  completion: @escaping (Result<Void, Failure>) -> Void) {
            guard !started, !cancelled, original != nil, payload != nil else {
                completion(.failure(.source)); return
            }
            started = true
            self.completion = completion
            self.allowed = allowed
            guard folder.isFileURL, IOSPrivateCaptureExport.validFilename(filename),
                  folder.startAccessingSecurityScopedResource() else {
                finish(.failure(.destination)); return
            }
            self.folder = folder
            let intent = NSFileAccessIntent.writingIntent(
                with: folder.appendingPathComponent(filename, isDirectory: false), options: [])
            self.intent = intent
            let coordinator = NSFileCoordinator()
            self.coordinator = coordinator
            // Waiting for a provider is asynchronous. All original-source and
            // owned-file operations finish inside this one main-queue accessor.
            coordinator.coordinate(with: [intent], queue: .main) { [self] error in
                MainActor.assumeIsolated {
                    let retainedCoordinator = self.coordinator
                    accessorExecuting = true
                    defer {
                        accessorExecuting = false
                        withExtendedLifetime(retainedCoordinator) {}
                    }
                    guard !cancelled else { finish(.failure(.cancelled)); return }
                    guard error == nil, self.folder != nil, let intent = self.intent,
                          let original = self.original, let payload = self.payload else {
                        finish(.failure(.destination)); return
                    }
                    do {
                        try store.withPrivateCaptureSource(records: original.records,
                            revision: original.revision, stamp: original.stamp) {
                            guard self.allowed?() == true, !cancelled else { throw Failure.source }
                            try IOSPrivateCaptureExport.writeNew(payload, at: intent.url)
                        }
                        finish(.success(()))
                    } catch let failure as Failure {
                        finish(.failure(failure))
                    } catch {
                        // Native, store and provider errors may contain private
                        // source/path details. Only fixed messages reach the UI.
                        finish(.failure(.source))
                    }
                }
            }
        }
    }

    static func prepare(profile expected: RouterProfile, store: IOSNodeBundleStore = .shared) throws -> Prepared {
        let snapshot = try store.candidateSnapshot()
        let original = Original(records: snapshot.records, revision: store.revision, stamp: snapshot.stamp)
        return try store.withPrivateCaptureSource(records: original.records,
            revision: original.revision, stamp: original.stamp) {
            // No current-bundle fallback: a single durable record must own the
            // selected ID. Duplicate IDs and corrupt records cannot be skipped.
            var selected: RouterProfile?
            for data in original.records.values {
                try IOSExternalExecution.validatePrivateNodeJSON(data)
                let bundle = try JSONDecoder().decode(ClientBundle.self, from: data)
                for profile in bundle.routerProfiles where profile.id == expected.id {
                    guard selected == nil else { throw Failure.source }
                    selected = profile
                }
            }
            guard let selected, selected == expected, IOSImportedShadowsocksSource.eligibleLiteral(selected) else {
                throw Failure.source
            }
            let captured = try IOSImportedShadowsocksSource.capture(selected)
            guard !captured.config.isEmpty, captured.config.utf8.count <= 4 * 1024 * 1024,
                  !captured.capture.isEmpty, captured.capture.utf8.count <= 8 * 1024 * 1024 else {
                throw Failure.source
            }
            var failure: NSError?
            let admitted = LibboxRouterNodeChainImportedMemberInput(captured.config, captured.capture, &failure)
            guard failure == nil, let admitted, !admitted.isEmpty else { throw Failure.source }
            var payload = try JSONSerialization.data(withJSONObject: [
                "config": captured.config, "capture": captured.capture,
            ], options: [.sortedKeys, .prettyPrinted])
            payload.append(0x0a)
            guard !payload.isEmpty, payload.count <= maximumBytes else { throw Failure.source }
            return Prepared(store: store, original: original, payload: payload,
                nodeName: selected.name.isEmpty ? selected.id : selected.name)
        }
    }

    static func validFilename(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        return bytes.count > 5 && bytes.count <= 96 && bytes.first != 46 && name.hasSuffix(".json") &&
            bytes.allSatisfy { (65...90).contains($0) || (97...122).contains($0) ||
                (48...57).contains($0) || $0 == 45 || $0 == 46 || $0 == 95 }
    }

    private static func sameFile(_ first: stat, _ second: stat) -> Bool {
        first.st_dev == second.st_dev && first.st_ino == second.st_ino &&
            second.st_mode & S_IFMT == S_IFREG && second.st_nlink == 1
    }

    /// A single create-only descriptor owns writes, Close, and any failed-file
    /// removal. The caller still holds the original catalog publication guard.
    private static func writeNew(_ payload: Data, at destination: URL) throws {
        guard destination.isFileURL, validFilename(destination.lastPathComponent) else { throw Failure.destination }
        let parent = destination.deletingLastPathComponent()
        var directory = open(parent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw Failure.destination }
        do {
            let name = destination.lastPathComponent
            var descriptor = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
            guard descriptor >= 0 else { throw Failure.destination }
            var original = stat()
            var identified = false
            do {
                guard fstat(descriptor, &original) == 0, original.st_mode & S_IFMT == S_IFREG,
                      original.st_nlink == 1, original.st_size == 0, original.st_uid == geteuid(),
                      original.st_mode & 0o077 == 0 else { throw Failure.incomplete }
                identified = true
                try payload.withUnsafeBytes { bytes in
                    var offset = 0
                    while offset < bytes.count {
                        let count = Darwin.write(descriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                        if count < 0 && errno == EINTR { continue }
                        guard count > 0 else { throw Failure.incomplete }
                        offset += count
                    }
                }
                var after = stat(), named = stat()
                guard fsync(descriptor) == 0, fstat(descriptor, &after) == 0,
                      sameFile(original, after), after.st_size == Int64(payload.count),
                      after.st_uid == original.st_uid, after.st_mode & 0o077 == 0,
                      fstatat(directory, name, &named, AT_SYMLINK_NOFOLLOW) == 0,
                      sameFile(original, named), named.st_size == Int64(payload.count),
                      named.st_uid == original.st_uid, named.st_mode & 0o077 == 0 else { throw Failure.incomplete }
                let owned = descriptor
                descriptor = -1 // A failed Close is never retried against a reused number.
                guard Darwin.close(owned) == 0 else { throw Failure.incomplete }
            } catch {
                if descriptor >= 0 {
                    let owned = descriptor
                    descriptor = -1
                    _ = Darwin.close(owned)
                }
                var named = stat()
                guard identified, fstatat(directory, name, &named, AT_SYMLINK_NOFOLLOW) == 0,
                      sameFile(original, named), unlinkat(directory, name, 0) == 0 else {
                    throw Failure.incomplete
                }
                throw error
            }
            // The file has already been written, fsynced and closed. A failed
            // directory retirement must not report that the saved file is absent.
            let owned = directory
            directory = -1
            guard Darwin.close(owned) == 0 else { throw Failure.savedUnconfirmed }
        } catch {
            if directory >= 0 {
                let owned = directory
                directory = -1
                guard Darwin.close(owned) == 0 else { throw Failure.incomplete }
            }
            throw error
        }
    }

}

@MainActor
struct IOSPrivateCaptureExportSheet: View {
    @EnvironmentObject var model: RouterVPNModel
    @Environment(\.dismiss) private var dismiss
    let original: IOSPrivateCaptureExport.Prepared
    @State private var filename = IOSPrivateCaptureExport.defaultFilename
    @State private var folder: URL?
    @State private var choosingFolder = false
    @State private var saving = false
    @State private var finished = false
    @State private var message = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Private capture") {
                    Text(original.nodeName).font(.headline)
                    Text("This JSON file contains the node's connection credentials. Choose a private folder.")
                    TextField("File name", text: $filename)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .disabled(saving || finished)
                    Button(folder == nil ? "Choose folder…" : "Change folder…") { choosingFolder = true }
                        .disabled(saving || finished)
                    if let folder { Text(folder.lastPathComponent).font(.caption).foregroundStyle(.secondary) }
                }
                Section {
                    Button(saving ? "Saving…" : "Save private capture") {
                        guard let folder, !saving, !finished else { return }
                        saving = true
                        original.save(in: folder, filename: filename, allowed: { !model.profileMutationBlocked }) { result in
                            saving = false
                            finished = true
                            switch result {
                            case .success:
                                model.message = "Private capture saved."
                                dismiss()
                            case .failure(let failure):
                                message = failure.message
                            }
                        }
                    }
                    .disabled(folder == nil || saving || finished || !IOSPrivateCaptureExport.validFilename(filename) || model.profileMutationBlocked)
                    if !message.isEmpty { Text(message).font(.caption).foregroundStyle(.secondary) }
                }
            }
            .navigationTitle("Export private capture")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(finished ? "Close" : "Cancel") { original.cancel(); dismiss() }
                }
            }
            .interactiveDismissDisabled(saving)
            .sheet(isPresented: $choosingFolder) {
                IOSPrivateCaptureFolderPicker { selected in
                    choosingFolder = false
                    if let selected { folder = selected }
                }
            }
        }
    }
}

@MainActor
private struct IOSPrivateCaptureFolderPicker: UIViewControllerRepresentable {
    let selected: (URL?) -> Void
    func makeCoordinator() -> Coordinator { Coordinator(selected: selected) }
    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.folder], asCopy: false)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }
    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}
    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let selected: (URL?) -> Void
        init(selected: @escaping (URL?) -> Void) { self.selected = selected }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            selected(urls.count == 1 && urls[0].isFileURL ? urls[0] : nil)
        }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { selected(nil) }
    }
}
