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

// CLI 数据命令：返回 PoC 状态 + 落盘结果（不重跑、不开 GUI）。
// 结果文件由 PoC 自身写入 Documents/wave4_clean_result.txt。
private var gLastJSON: String = ""
@_cdecl("CoreMediaPoCResultJSON")
public func CoreMediaPoCResultJSON() -> UnsafePointer<CChar> {
    let fm = FileManager.default
    let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first
    var result = "{\"ok\":false,\"error\":\"no-result\"}"
    if let d = docs {
        let p = d.appendingPathComponent("wave4_clean_result.txt")
        if let txt = try? String(contentsOf: p, encoding: .utf8) {
            let safe = txt.replacingOccurrences(of: "\\", with: "\\\\")
                          .replacingOccurrences(of: "\"", with: "\\\"")
                          .replacingOccurrences(of: "\n", with: "\\n")
            result = "{\"ok\":true,\"file\":\"" + p.path + "\",\"result\":\"" + safe + "\"}"
        } else {
            result = "{\"ok\":false,\"error\":\"result-file-not-found\",\"path\":\"" + p.path + "\"}"
        }
    }
    gLastJSON = result
    return (gLastJSON as NSString).utf8String!
}
