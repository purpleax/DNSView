import AppKit
import CoreText
import UniformTypeIdentifiers
import WebKit

/// Both file formats receive the same ordered, already filtered plain text.
/// No HTML, scripts or URLs are loaded by the PDF renderer.
enum ReportPDF {
    struct Block: Codable, Sendable {
        enum Kind: String, Codable, Sendable {
            case title, meta, section, heading, body, evidence
        }
        let kind: Kind
        let text: String
    }

    static func render(_ blocks: [Block]) throws -> Data {
        var paper = CGRect(x: 0, y: 0, width: 595, height: 842)
        let data = NSMutableData()
        guard !blocks.isEmpty, let consumer = CGDataConsumer(data: data),
              let context = CGContext(consumer: consumer, mediaBox: &paper, nil) else {
            throw CocoaError(.fileWriteUnknown)
        }
        let ink = CGColor(red: 0.09, green: 0.17, blue: 0.26, alpha: 1)
        let teal = CGColor(red: 0, green: 0.37, blue: 0.38, alpha: 1)
        let slate = CGColor(red: 0.29, green: 0.36, blue: 0.44, alpha: 1)
        let margin: CGFloat = 44
        let width = paper.width - margin * 2
        var page = 0
        var y: CGFloat = 0
        func styled(_ text: String, _ font: NSFont, _ color: CGColor) -> NSAttributedString {
            NSAttributedString(string: text, attributes: [.font: font,
                NSAttributedString.Key(kCTForegroundColorAttributeName as String): color])
        }
        func newPage() {
            if page > 0 { context.endPDFPage() }
            context.beginPDFPage(nil)
            page += 1
            context.setFillColor(teal)
            context.fill(CGRect(x: margin, y: 783, width: width, height: 1))
            let font = NSFont.systemFont(ofSize: 10, weight: .semibold)
            context.textPosition = CGPoint(x: margin, y: 794)
            CTLineDraw(CTLineCreateWithAttributedString(styled("DNSView", font, teal)), context)
            context.textPosition = CGPoint(x: margin, y: 27)
            CTLineDraw(CTLineCreateWithAttributedString(styled("Page \(page)", font, slate)), context)
            y = 770
        }
        newPage()
        for block in blocks where !block.text.isEmpty {
            let font: NSFont
            let color: CGColor
            var keep: CGFloat = 0
            switch block.kind {
            case .title: font = .systemFont(ofSize: 24, weight: .bold); color = ink; keep = 32
            case .section: font = .systemFont(ofSize: 16, weight: .bold); color = teal; keep = 55; y -= 10
            case .heading: font = .systemFont(ofSize: 12, weight: .semibold); color = ink; keep = 20; y -= 4
            case .meta: font = .systemFont(ofSize: 10); color = slate
            case .body: font = .systemFont(ofSize: 11); color = ink
            case .evidence: font = .monospacedSystemFont(ofSize: 9, weight: .regular); color = slate
            }
            let height = ceil(font.ascender - font.descender + 3)
            if y - height - keep < margin { newPage() }
            let text = styled(block.text, font, color)
            let setter = CTTypesetterCreateWithAttributedString(text)
            var start = 0
            while start < text.length {
                if y - height < margin { newPage() }
                let count = CTTypesetterSuggestLineBreak(setter, start, width)
                guard count > 0 else { throw CocoaError(.fileWriteUnknown) }
                let line = CTTypesetterCreateLine(setter, CFRange(location: start, length: count))
                context.textPosition = CGPoint(x: margin, y: y - font.ascender)
                CTLineDraw(line, context)
                y -= height
                start += count
            }
            y -= 5
        }
        context.endPDFPage()
        context.closePDF()
        return data as Data
    }
}

extension WebView.Coordinator: WKScriptMessageHandlerWithReply {
    @MainActor
    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage,
                               replyHandler: @escaping (Any?, String?) -> Void) {
        guard message.frameInfo.isMainFrame, isEngine(message.frameInfo.request.url),
              let window = message.webView?.window, let json = message.body as? String else {
            replyHandler(nil, "Export is only available in DNSView.")
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.pdf]
        panel.nameFieldStringValue = "DNSView.pdf"
        panel.beginSheetModal(for: window) { answer in
            guard answer == .OK, let url = panel.url else { replyHandler(false, nil); return }
            Task {
                do {
                    let data = try await Task.detached(priority: .userInitiated) {
                        let blocks = try JSONDecoder().decode([ReportPDF.Block].self, from: Data(json.utf8))
                        return try ReportPDF.render(blocks)
                    }.value
                    try data.write(to: url, options: .atomic)
                    replyHandler(true, nil)
                } catch {
                    replyHandler(nil, error.localizedDescription)
                }
            }
        }
    }
}
