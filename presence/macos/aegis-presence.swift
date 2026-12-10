// aegis-presence: the owner's presence key (ADR 0019).
//
// A P-256 key created in the Secure Enclave with `userPresence`: every signature needs
// Touch ID or the login password. The private key never leaves the Secure Enclave; the
// file this tool writes is the key's encrypted handle, usable only on this Mac and only
// with a human present.
//
//   aegis-presence create <key-file>     create the key, print its public key (base64)
//   aegis-presence public <key-file>     print the public key
//   aegis-presence sign <key-file>       read {"message"} JSON on stdin (an AEGIS-OWNER-V2
//                                        challenge), prompt with its summary line, print
//                                        the DER signature (base64)
//   aegis-presence --version             print "aegis-presence <version>" (`aegis doctor`)
//
// Exit codes: 0 ok, 2 usage, 3 not available, 4 cancelled or failed authentication,
// 5 other error. Nothing secret is ever printed.
import CryptoKit
import Foundation
import LocalAuthentication

func fail(_ code: Int32, _ msg: String) -> Never {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
    exit(code)
}

// The AEGIS release this helper ships with (kept equal to Cargo.toml by a test).
let aegisVersion = "2.3.0"

let args = CommandLine.arguments
if args.count == 2 && args[1] == "--version" {
    print("aegis-presence \(aegisVersion)")
    exit(0)
}
guard args.count == 3 else { fail(2, "usage: aegis-presence create|public|sign <key-file>") }
let path = URL(fileURLWithPath: args[2])
guard SecureEnclave.isAvailable else { fail(3, "this Mac has no Secure Enclave") }

func publicKey(_ k: SecureEnclave.P256.Signing.PrivateKey) -> String {
    k.publicKey.x963Representation.base64EncodedString()
}

func load(_ ctx: LAContext? = nil) -> SecureEnclave.P256.Signing.PrivateKey {
    guard let blob = try? Data(contentsOf: path) else { fail(5, "cannot read \(path.path)") }
    do {
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: ctx)
    } catch {
        fail(5, "\(path.path) is not a presence key of this Mac")
    }
}

switch args[1] {
case "create":
    if FileManager.default.fileExists(atPath: path.path) { fail(5, "\(path.path) already exists") }
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &err)
    else { fail(5, "cannot create the access control") }
    do {
        let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac)
        let dir = path.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        guard FileManager.default.createFile(atPath: path.path, contents: k.dataRepresentation,
                                             attributes: [.posixPermissions: 0o600])
        else { fail(5, "cannot write \(path.path)") }
        print(publicKey(k))
    } catch {
        fail(5, "cannot create the key: \(error.localizedDescription)")
    }
case "public":
    print(publicKey(load()))
case "sign":
    let input = FileHandle.standardInput.readData(ofLength: 64 * 1024)
    guard let obj = try? JSONSerialization.jsonObject(with: input) as? [String: Any],
          let message = obj["message"] as? String
    else { fail(2, "stdin must be {\"message\": …}") }
    // The prompt comes from the message itself: the custodian's summary of what this
    // signature authorizes. Anything else is refused, so a caller cannot show one action
    // and have another signed.
    let parts = message.split(separator: "\n", omittingEmptySubsequences: false)
    guard parts.count == 5, parts[0] == "AEGIS-OWNER-V2",
          parts[1] == "session" || parts[1] == "step_up",
          !parts[4].trimmingCharacters(in: .whitespaces).isEmpty
    else { fail(2, "not an AEGIS owner challenge") }
    let reason = "AEGIS: " + parts[4]
    let ctx = LAContext()
    ctx.localizedReason = reason
    let key = load(ctx)
    do {
        let sig = try key.signature(for: Data(message.utf8))
        print(sig.derRepresentation.base64EncodedString())
    } catch let e as LAError where [.userCancel, .appCancel, .systemCancel, .authenticationFailed, .userFallback].contains(e.code) {
        fail(4, "presence not confirmed")
    } catch {
        fail(4, "presence not confirmed: \(error.localizedDescription)")
    }
default:
    fail(2, "usage: aegis-presence create|public|sign <key-file>")
}
