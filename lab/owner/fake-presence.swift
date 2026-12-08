// TEST ONLY. Same interface as presence/macos/aegis-presence.swift, but the key is a
// software P-256 key in a file and nothing asks for presence. lab/owner/e2e.sh uses it to
// drive the owner plane without a human. Never install it.
import CryptoKit
import Foundation

func fail(_ code: Int32, _ msg: String) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(code)
}
let args = CommandLine.arguments
guard args.count == 3 else { fail(2, "usage: fake-presence create|public|sign <key-file>") }
let path = URL(fileURLWithPath: args[2])
func load() -> P256.Signing.PrivateKey {
    guard let d = try? Data(contentsOf: path), let k = try? P256.Signing.PrivateKey(rawRepresentation: d)
    else { fail(5, "cannot read key") }
    return k
}
switch args[1] {
case "create":
    let k = P256.Signing.PrivateKey()
    FileManager.default.createFile(atPath: path.path, contents: k.rawRepresentation, attributes: [.posixPermissions: 0o600])
    print(k.publicKey.x963Representation.base64EncodedString())
case "public":
    print(load().publicKey.x963Representation.base64EncodedString())
case "sign":
    let input = FileHandle.standardInput.readDataToEndOfFile()
    guard let o = try? JSONSerialization.jsonObject(with: input) as? [String: Any],
          let m = o["message"] as? String else { fail(2, "bad input") }
    let parts = m.split(separator: "\n", omittingEmptySubsequences: false)
    guard parts.count == 5, parts[0] == "AEGIS-OWNER-V2" else { fail(2, "not an AEGIS owner challenge") }
    let r = "AEGIS: " + parts[4]
    if let log = ProcessInfo.processInfo.environment["FAKE_PRESENCE_LOG"] {
        let h = FileHandle(forWritingAtPath: log) ?? { FileManager.default.createFile(atPath: log, contents: nil); return FileHandle(forWritingAtPath: log)! }()
        h.seekToEndOfFile(); h.write((r + "\n").data(using: .utf8)!)
    }
    if ProcessInfo.processInfo.environment["FAKE_PRESENCE_DENY"] != nil { fail(4, "presence not confirmed") }
    print(try! load().signature(for: Data(m.utf8)).derRepresentation.base64EncodedString())
default: fail(2, "usage")
}
