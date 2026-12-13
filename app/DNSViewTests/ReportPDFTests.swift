import PDFKit
import XCTest
@testable import DNSView

final class ReportPDFTests: XCTestCase {
    func testLongRecordsStayOnPaper() throws {
        let data = try ReportPDF.render([
            .init(kind: .title, text: "Discovery report"),
            .init(kind: .meta, text: "example.test · 13 Dec 2026"),
            .init(kind: .section, text: "Summary"),
            .init(kind: .body, text: "Mail records were checked."),
            .init(kind: .heading, text: "Evidence"),
            .init(kind: .evidence, text: String(repeating: "W", count: 15000) + "\nEnd of record")
        ])
        let doc = try XCTUnwrap(PDFDocument(data: data))
        XCTAssertGreaterThan(doc.pageCount, 1)
        XCTAssertLessThan(doc.pageCount, 10)
        XCTAssertEqual(doc.string?.filter { $0 == "W" }.count, 15000)
        XCTAssertTrue(doc.string?.contains("End of record") == true)
        for i in 0..<doc.pageCount {
            let page = try XCTUnwrap(doc.page(at: i))
            let paper = page.bounds(for: .mediaBox)
            let text = try XCTUnwrap(page.selection(for: NSRange(location: 0, length: page.numberOfCharacters)))
            XCTAssertTrue(paper.insetBy(dx: 20, dy: 10).contains(text.bounds(for: page)))
        }
    }
}
