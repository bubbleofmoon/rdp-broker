import AppKit

// Original two-display mark, rendered from the same geometry for each
// macOS icon size. Draw in a 1024-point square with transparent margins.
let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let size = points * scale
        guard let image = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
                                           bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                           colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
              let context = NSGraphicsContext(bitmapImageRep: image) else { exit(1) }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        let factor = CGFloat(size) / 1024
        context.cgContext.scaleBy(x: factor, y: factor)
        let ink = NSColor(srgbRed: 0.055, green: 0.18, blue: 0.21, alpha: 1)
        let seafoam = NSColor(srgbRed: 0.64, green: 0.96, blue: 0.85, alpha: 1)
        let tile = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 186, yRadius: 186)
        ink.setFill()
        tile.fill()
        for (x, y, color) in [(CGFloat(262),CGFloat(416), seafoam), (CGFloat(416),CGFloat(276), NSColor.white)] {
            let frame = NSBezierPath(roundedRect: NSRect(x: x, y: y, width: 346, height: 276), xRadius: 56, yRadius: 56)
            frame.lineWidth = 56
            ink.setFill()
            frame.fill()
            color.setStroke()
            frame.stroke()
        }
        let signal = NSBezierPath()
        signal.move(to: NSPoint(x: 498, y: 414))
        signal.line(to: NSPoint(x: 556, y: 414))
        signal.line(to: NSPoint(x: 586, y: 468))
        signal.line(to: NSPoint(x: 620, y: 360))
        signal.line(to: NSPoint(x: 650, y: 414))
        signal.line(to: NSPoint(x: 680, y: 414))
        signal.lineCapStyle = .round
        signal.lineJoinStyle = .round
        signal.lineWidth = 30
        seafoam.setStroke()
        signal.stroke()
        NSGraphicsContext.restoreGraphicsState()
        let name = "icon_\(points)x\(points)" + (scale == 1 ? "" : "@2x") + ".png"
        guard let png = image.representation(using: .png, properties: [:]) else { exit(1) }
        try png.write(to: directory.appendingPathComponent(name))
    }
}
