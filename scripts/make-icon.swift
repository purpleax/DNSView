// Draws dnsview's app icon with macOS's own graphics and writes the sizes
// an asset catalog needs. It downloads nothing.
//
// Usage:
//     swift scripts/make-icon.swift app/DNSView/Assets.xcassets/AppIcon.appiconset
//
// The picture is a small tree: one root with three names under it, on a
// blue rounded square.
import AppKit
import Foundation

guard CommandLine.arguments.count == 2 else {
    FileHandle.standardError.write(Data("usage: swift make-icon.swift <AppIcon.appiconset folder>\n".utf8))
    exit(2)
}
let folder = URL(fileURLWithPath: CommandLine.arguments[1])

func draw(_ size: Int) -> Data {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8, samplesPerPixel: 4,
        hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: size, height: size)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let ctx = NSGraphicsContext.current!.cgContext
    // Work in a 1024-unit square whatever the output size.
    ctx.scaleBy(x: CGFloat(size) / 1024, y: CGFloat(size) / 1024)

    // The standard macOS icon shape: an 824-unit rounded square, centred.
    let plate = CGRect(x: 100, y: 100, width: 824, height: 824)
    let shape = CGPath(roundedRect: plate, cornerWidth: 185, cornerHeight: 185, transform: nil)
    ctx.saveGState()
    ctx.addPath(shape)
    ctx.clip()
    let colours = [CGColor(red: 0.16, green: 0.50, blue: 0.96, alpha: 1), CGColor(red: 0.03, green: 0.27, blue: 0.68, alpha: 1)] as CFArray
    let gradient = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: colours, locations: [0, 1])!
    ctx.drawLinearGradient(gradient, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
    ctx.restoreGState()

    let white = CGColor(red: 1, green: 1, blue: 1, alpha: 1)
    let root = CGPoint(x: 512, y: 690)
    let leaves = [CGPoint(x: 300, y: 350), CGPoint(x: 512, y: 350), CGPoint(x: 724, y: 350)]
    let bar: CGFloat = 520

    ctx.setStrokeColor(white)
    ctx.setLineWidth(34)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.move(to: root)
    ctx.addLine(to: CGPoint(x: root.x, y: bar))
    ctx.move(to: CGPoint(x: leaves[0].x, y: leaves[0].y))
    ctx.addLine(to: CGPoint(x: leaves[0].x, y: bar))
    ctx.addLine(to: CGPoint(x: leaves[2].x, y: bar))
    ctx.addLine(to: CGPoint(x: leaves[2].x, y: leaves[2].y))
    ctx.move(to: CGPoint(x: leaves[1].x, y: bar))
    ctx.addLine(to: leaves[1])
    ctx.strokePath()

    ctx.setFillColor(white)
    ctx.fillEllipse(in: CGRect(x: root.x - 82, y: root.y - 82, width: 164, height: 164))
    for p in leaves {
        ctx.fillEllipse(in: CGRect(x: p.x - 64, y: p.y - 64, width: 128, height: 128))
    }
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
var images: [[String: String]] = []
for (points, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
    let name = "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
    try draw(points * scale).write(to: folder.appendingPathComponent(name))
    images.append(["idiom": "mac", "size": "\(points)x\(points)", "scale": "\(scale)x", "filename": name])
}
let contents: [String: Any] = ["images": images, "info": ["author": "xcode", "version": 1]]
let json = try JSONSerialization.data(withJSONObject: contents, options: [.prettyPrinted, .sortedKeys])
try json.write(to: folder.appendingPathComponent("Contents.json"))
print("wrote \(images.count) sizes to \(folder.path)")
