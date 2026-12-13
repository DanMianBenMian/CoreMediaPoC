//
//  CoreMediaPoCEntry.swift — CoreMedia PoC dylib 入口（RyConsole 宿主集成）
//
import SwiftUI
import UIKit
import Foundation

@_cdecl("CoreMediaPoCCreateViewController")
public func CoreMediaPoCCreateViewController() -> UIViewController {
    let host = UIHostingController(rootView: NavigationStack { ContentView() })
    host.title = "CoreMedia PoC"
    return host
}

@_cdecl("CoreMediaPoCVersion")
public func CoreMediaPoCVersion() -> UnsafePointer<CChar> {
    let s = "CVE-2026-112706-1.0"
    return (s as NSString).utf8String!
}

// CLI 数据命令：返回 PoC 落盘结果（不重跑、不开 GUI）。
// 交互版 GUI 导出写 wave4_export_<ts>.txt；兼容旧版 wave4_clean_result.txt。
private var gLastJSON: String = ""
@_cdecl("CoreMediaPoCResultJSON")
public func CoreMediaPoCResultJSON() -> UnsafePointer<CChar> {
    let fm = FileManager.default
    var result = "{\"ok\":false,\"error\":\"no-result\"}"
    if let d = fm.urls(for: .documentDirectory, in: .userDomainMask).first {
        var candidates: [URL] = []
        if let e = try? fm.contentsOfDirectory(at: d, includingPropertiesForKeys: [.creationDateKey], options: .skipsHiddenFiles) {
            candidates = e.filter { $0.lastPathComponent.hasPrefix("wave4_export_") && $0.pathExtension == "txt" }
                .sorted { (a, b) in
                    let ta = (try? a.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
                    let tb = (try? b.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
                    return ta > tb
                }
        }
        candidates.append(d.appendingPathComponent("wave4_clean_result.txt"))
        for p in candidates {
            if let txt = try? String(contentsOf: p, encoding: .utf8) {
                let safe = txt.replacingOccurrences(of: "\\", with: "\\\\")
                              .replacingOccurrences(of: "\"", with: "\\\"")
                              .replacingOccurrences(of: "\n", with: "\\n")
                result = "{\"ok\":true,\"file\":\"" + p.path + "\",\"result\":\"" + safe + "\"}"
                break
            }
        }
    }
    gLastJSON = result
    return (gLastJSON as NSString).utf8String!
}
