import SwiftUI
import VisionKit
import AVFoundation

struct QRScan: View {
    let complete: (String?) -> Void
    @State private var allowed: Bool?
    var body: some View {
        NavigationStack {
            Group {
                if allowed == true {
                    Camera(complete: complete)
                        .overlay(alignment: .bottom) {
                            Text("对准私密连接二维码").padding(12)
                                .background(.regularMaterial,in: Capsule()).padding()
                        }
                } else if allowed == false {
                    ContentUnavailableView("当前无法扫码", systemImage: "camera",
                        description: Text("请检查相机权限和设备支持情况，也可以返回粘贴链接。"))
                } else {
                    ProgressView("正在检查相机权限")
                }
            }
            .navigationTitle("扫描二维码").navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement:.cancellationAction) { Button("取消") { complete(nil) } } }
        }
        .task {
            guard DataScannerViewController.isSupported else { allowed = false; return }
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            allowed = granted && DataScannerViewController.isAvailable
        }
    }
}

private struct Camera: UIViewControllerRepresentable {
    let complete: (String?) -> Void
    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let complete: (String?) -> Void
        var finished = false
        init(_ complete: @escaping (String?) -> Void) { self.complete = complete }
        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !finished else { return }
            for case .barcode(let code) in items {
                if let raw = code.payloadStringValue {
                    finished = true
                    scanner.stopScanning()
                    complete(raw)
                    return
                }
            }
        }
        func dataScanner(_ scanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            if !finished { finished = true; complete(nil) }
        }
    }
    func makeCoordinator() -> Coordinator { Coordinator(complete) }
    func makeUIViewController(context: Context) -> DataScannerViewController {
        let camera = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced, recognizesMultipleItems: false, isHighlightingEnabled: true)
        camera.delegate = context.coordinator
        DispatchQueue.main.async {
            do { try camera.startScanning() }
            catch { complete(nil) }
        }
        return camera
    }
    func updateUIViewController(_ camera: DataScannerViewController, context: Context) {}
    static func dismantleUIViewController(_ camera: DataScannerViewController, coordinator: Coordinator) {
        camera.stopScanning()
        camera.delegate = nil
    }
}
