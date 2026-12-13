import AppKit
import SwiftUI
import UniformTypeIdentifiers
import WebKit

/// Hosts the engine's page in the app window. The page is served by the
/// engine on 127.0.0.1; this view goes nowhere else.
struct WebView: NSViewRepresentable {
    let endpoint: Endpoint
    let model: AppModel

    func makeCoordinator() -> Coordinator { Coordinator(endpoint: endpoint, model: model) }

    func makeNSView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.addScriptMessageHandler(context.coordinator, contentWorld: .page, name: "reportPDF")
        // Hand the page the launch token before any of its own script runs.
        let token = String(data: try! JSONEncoder().encode(endpoint.token), encoding: .utf8)!
        config.userContentController.addUserScript(WKUserScript(
            source: "window.DNSVIEW_TOKEN = \(token);", injectionTime: .atDocumentStart, forMainFrameOnly: true))

        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        view.uiDelegate = context.coordinator
        view.allowsBackForwardNavigationGestures = false
        view.allowsLinkPreview = false
        #if DEBUG
        view.isInspectable = true
        #endif
        view.load(URLRequest(url: endpoint.base))
        model.webView = view
        return view
    }

    func updateNSView(_ view: WKWebView, context: Context) {}

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
        let endpoint: Endpoint
        let model: AppModel

        init(endpoint: Endpoint, model: AppModel) {
            self.endpoint = endpoint
            self.model = model
        }

        /// Only the engine's own address may load in the window.
        func isEngine(_ url: URL?) -> Bool {
            guard let url else { return false }
            return url.scheme == "http" && url.host == "127.0.0.1" && url.port == Int(endpoint.port)
        }

        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
            if action.shouldPerformDownload, action.request.url?.scheme == "blob" { return .download }
            return isEngine(action.request.url) ? .allow : .cancel
        }

        func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse) async -> WKNavigationResponsePolicy {
            isEngine(response.response.url) ? .allow : .cancel
        }

        func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
            download.delegate = self
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            model.pageLoaded()
        }

        // The page never opens new windows.
        func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
            nil
        }

        /// An export from the page: ask where to save it.
        @MainActor
        func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String) async -> URL? {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = suggestedFilename
            panel.canCreateDirectories = true
            guard let window = download.webView?.window else {
                return panel.runModal() == .OK ? Self.fresh(panel.url) : nil
            }
            let answer = await panel.beginSheetModal(for: window)
            return answer == .OK ? Self.fresh(panel.url) : nil
        }

        /// WebKit will not overwrite a file; the save panel has already
        /// asked, so remove the old one.
        private static func fresh(_ url: URL?) -> URL? {
            if let url { try? FileManager.default.removeItem(at: url) }
            return url
        }

        func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
            let alert = NSAlert()
            alert.messageText = "The export could not be saved"
            alert.informativeText = error.localizedDescription
            alert.runModal()
        }
    }
}
