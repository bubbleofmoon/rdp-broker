import Foundation
import ImageIO
import Vision

enum QRImport {
    static func read(_ url: URL) -> String? {
        let limit = 8 * 1024 * 1024
        guard url.isFileURL,
              let info = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey, .isSymbolicLinkKey]),
              info.isRegularFile == true, info.isSymbolicLink != true, let size = info.fileSize,
              (1...limit).contains(size), let file = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? file.close() }
        guard let data = try? file.read(upToCount: limit + 1), data.count == size,
              let source = CGImageSourceCreateWithData(data as CFData, nil),
              let type = CGImageSourceGetType(source) as String?, ["public.png", "public.jpeg"].contains(type),
              CGImageSourceGetCount(source) == 1,
              let attributes = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = attributes[kCGImagePropertyPixelWidth] as? Int, (1...8192).contains(width),
              let height = attributes[kCGImagePropertyPixelHeight] as? Int, (1...8192).contains(height),
              width * height <= 32_000_000 else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceThumbnailMaxPixelSize: 2400,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceCreateThumbnailFromImageAlways: true
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else { return nil }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        do { try VNImageRequestHandler(cgImage: image).perform([request]) }
        catch { return nil }
        guard let results = request.results, results.count == 1, let raw = results.first?.payloadStringValue,
              raw.utf8.count <= 8192 else { return nil }
        return raw
    }
}
