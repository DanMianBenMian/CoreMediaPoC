//
//  CoreMediaPoCEntry.swift — CoreMedia PoC dylib 入口（RyConsole 宿主集成）
//
import SwiftUI
import UIKit
import Foundation

@_cdecl("CoreMediaPoCCreateViewController")
public func CoreMediaPoCCreateViewController() -> UIViewController {
    let host = UIHostingController(rootView: ContentView())
    host.title = "CoreMedia PoC"
    return host
}

@_cdecl("CoreMediaPoCVersion")
public func CoreMediaPoCVersion() -> UnsafePointer<CChar> {
    let s = "CVE-2026-112706-1.0"
    return (s as NSString).utf8String!
}

// CLI 数据命令（独立于 GUI）：返回 run.log + 恢复的 bin/zip 产物，不重跑。
private var gLastJSON: String = ""
@_cdecl("CoreMediaPoCResultJSON")
public func CoreMediaPoCResultJSON() -> UnsafePointer<CChar> {
    let fm = FileManager.default
    var obj: [String: Any] = ["ok": false, "error": "no-result"]
    if let d = fm.urls(for: .documentDirectory, in: .userDomainMask).first {
        var result: [String: Any] = [:]
        // 日志 run.log
        let logURL = d.appendingPathComponent("run.log")
        if let txt = try? String(contentsOf: logURL, encoding: .utf8) {
            result["log"] = txt
            result["logPath"] = logURL.path
        }
        // 恢复产物：<name>.bin / <name>.zip（导出的是二进制文件，不是日志）
        var artifacts: [[String: Any]] = []
        if let files = try? fm.contentsOfDirectory(at: d, includingPropertiesForKeys: [.creationDateKey], options: .skipsHiddenFiles) {
            for u in files {
                let ext = u.pathExtension.lowercased()
                guard ext == "bin" || ext == "zip" else { continue }
                let size = (try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                artifacts.append(["name": u.lastPathComponent, "size": size,
                                  "path": u.path, "ext": ext,
                                  "b64": (try? Data(contentsOf: u))?.base64EncodedString() ?? ""])
            }
        }
        result["artifacts"] = artifacts
        if result["log"] != nil || !artifacts.isEmpty {
            result["ok"] = true
            obj = result
        } else {
            obj = ["ok": false, "error": "no-result", "hint": "先在 GUI 里 Run 并导出，产物为 Documents 下的 .bin/.zip"]
        }
    }
    if let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
       let str = String(data: data, encoding: .utf8) {
        gLastJSON = str
    }
    return (gLastJSON as NSString).utf8String!
}


// CLI：指定路径跑 PoC（同步阻塞，与 GUI 的 Run 共用同一条链）。
// 入参 C 字符串绝对路径；返回 JSON {ok,log,artifacts:[{name,size,ext,path,b64}]}。
private var gRunJSON: String = ""
@_cdecl("CoreMediaPoCRun")
public func CoreMediaPoCRun(_ pathPtr: UnsafePointer<CChar>?) -> UnsafePointer<CChar> {
    let path = pathPtr.map { String(cString: $0) } ?? ""
    var lines: [String] = []
    if path.hasPrefix("/") {
        runChain(targetPath: path) { line in lines.append(line) }
    } else {
        lines.append("Invalid target: enter an absolute file or directory path")
    }

    let fm = FileManager.default
    var obj: [String: Any] = [
        "ok": path.hasPrefix("/"),
        "path": path,
        "log": lines.joined(separator: "\n")
    ]
    if let d = fm.urls(for: .documentDirectory, in: .userDomainMask).first {
        var arts: [[String: Any]] = []
        if let files = try? fm.contentsOfDirectory(at: d, includingPropertiesForKeys: [], options: .skipsHiddenFiles) {
            for u in files {
                let ext = u.pathExtension.lowercased()
                guard ext == "bin" || ext == "zip" else { continue }
                let size = (try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                arts.append(["name": u.lastPathComponent, "size": size, "ext": ext,
                             "path": u.path, "b64": (try? Data(contentsOf: u))?.base64EncodedString() ?? ""])
            }
        }
        obj["artifacts"] = arts
    }
    if let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
       let str = String(data: data, encoding: .utf8) {
        gRunJSON = str
    }
    return (gRunJSON as NSString).utf8String!
}
