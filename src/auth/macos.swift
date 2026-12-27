// The Mac's security chip. Apple offers it only to Swift in a way that needs no paid
// account. See macos.rs, which calls these.
//
// Each entry has its own key, which the chip made and only the chip can use, after it asked
// the person. Encrypting needs only the public half, so saving asks nobody.
//
// An entry: the length of the chip's key (2 bytes, big-endian), that key, encrypted by the
// chip for itself, a one-time public key (65 bytes), and the encrypted passphrase.
import CryptoKit
import Foundation
import LocalAuthentication

typealias ChipKey = SecureEnclave.P256.KeyAgreement.PrivateKey
typealias OneTimeKey = P256.KeyAgreement.PrivateKey

let oneTimeSize = 65

// The same numbers as in macos.rs. Anything from 0 up is the length of the result.
let refused = -1
let failed = -2
let unreadable = -3

struct Problem: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

/// Runs `action` and copies its result to `out`, or the text of its error.
func reply(_ out: UnsafeMutableRawBufferPointer, _ action: () throws -> Data) -> Int {
    do {
        var result = try action()
        defer { result.resetBytes(in: 0..<result.count) }
        guard result.count <= out.count else { throw Problem("it is too long") }
        result.copyBytes(to: out)
        return result.count
    } catch {
        out.copyBytes(from: Data(error.localizedDescription.utf8).prefix(out.count - 1))
        return error is LAError ? failed : unreadable
    }
}

/// `name` is part of what is authenticated, so an entry cannot stand in for another.
func secret(_ shared: SharedSecret, _ oneTime: Data, _ name: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: oneTime, sharedInfo: name, outputByteCount: 32)
}

/// What approving means: Touch ID, an Apple Watch or the account's password.
func rule(asking: Bool) throws -> SecAccessControl {
    var problem: Unmanaged<CFError>?
    let flags: SecAccessControlCreateFlags =
        asking ? [.privateKeyUsage, .userPresence] : .privateKeyUsage
    let place = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    guard let rule = SecAccessControlCreateWithFlags(nil, place, flags, &problem) else {
        throw problem?.takeRetainedValue() ?? Problem("macOS gave no reason")
    }
    return rule
}

@_cdecl("pinentry_bio_seal")
public func seal(
    name: UnsafeRawPointer, nameSize: Int, text: UnsafeRawPointer, textSize: Int, asking: Bool,
    out: UnsafeMutableRawPointer, outSize: Int
) -> Int {
    reply(UnsafeMutableRawBufferPointer(start: out, count: outSize)) {
        let chip = try ChipKey(accessControl: rule(asking: asking))
        let once = OneTimeKey()
        let oneTime = once.publicKey.x963Representation
        let shared = try once.sharedSecretFromKeyAgreement(with: chip.publicKey)
        let key = secret(shared, oneTime, Data(bytes: name, count: nameSize))
        let plain = UnsafeRawBufferPointer(start: text, count: textSize)
        let box = try ChaChaPoly.seal(plain, using: key)
        let blob = chip.dataRepresentation
        let size = withUnsafeBytes(of: UInt16(blob.count).bigEndian) { Data($0) }
        return size + blob + oneTime + box.combined
    }
}

/// The parts of macOS below `LAError` have their own errors for the same thing.
func isCancelled(_ error: Error) -> Bool {
    let error = error as NSError
    switch error.domain {
    case NSOSStatusErrorDomain: return error.code == Int(errSecUserCanceled)
    // `canceledByUser` and `authenticationFailed` of `TKError`.
    case "CryptoTokenKit": return error.code == -4 || error.code == -5
    default: return false
    }
}

/// Asks the person, and waits up to `seconds` for them.
@_cdecl("pinentry_bio_open")
public func open(
    name: UnsafeRawPointer, nameSize: Int, entry: UnsafeRawPointer, entrySize: Int,
    reason: UnsafePointer<CChar>, seconds: Double,
    out: UnsafeMutableRawPointer, outSize: Int
) -> Int {
    let context = LAContext()
    context.localizedReason = String(cString: reason)
    let end = Date(timeIntervalSinceNow: seconds)
    // Closes the dialog.
    DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { context.invalidate() }
    var isRefused = false
    let result = reply(UnsafeMutableRawBufferPointer(start: out, count: outSize)) {
        let entry = [UInt8](UnsafeRawBufferPointer(start: entry, count: entrySize))
        guard entry.count > 2 else { throw Problem("damaged entry") }
        let blobEnd = 2 + (Int(entry[0]) << 8) + Int(entry[1])
        let boxStart = blobEnd + oneTimeSize
        guard entry.count > boxStart else { throw Problem("damaged entry") }
        let oneTime = Data(entry[blobEnd..<boxStart])
        let box = try ChaChaPoly.SealedBox(combined: entry[boxStart...])
        let sender = try P256.KeyAgreement.PublicKey(x963Representation: oneTime)
        do {
            let chip = try ChipKey(
                dataRepresentation: Data(entry[2..<blobEnd]), authenticationContext: context)
            let shared = try chip.sharedSecretFromKeyAgreement(with: sender)
            let key = secret(shared, oneTime, Data(bytes: name, count: nameSize))
            return try ChaChaPoly.open(box, using: key)
        } catch {
            let refusals: [LAError.Code] = [
                .authenticationFailed, .userCancel, .userFallback, .systemCancel, .appCancel,
            ]
            let code = (error as? LAError)?.code
            isRefused =
                Date() >= end || code.map(refusals.contains) ?? false || isCancelled(error)
            throw error
        }
    }
    return result < 0 && isRefused ? refused : result
}

/// For `--check`. Asks nobody. 1 with Touch ID, 0 with only the password.
@_cdecl("pinentry_bio_can_ask")
public func canAsk(out: UnsafeMutableRawPointer, outSize: Int) -> Int {
    var hasTouch = false
    let result = reply(UnsafeMutableRawBufferPointer(start: out, count: outSize)) {
        guard SecureEnclave.isAvailable else { throw Problem("this Mac has no Secure Enclave") }
        var problem: NSError?
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &problem) else {
            throw problem ?? Problem("macOS gave no reason")
        }
        hasTouch = context.canEvaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics, error: nil)
        return Data()
    }
    return result < 0 ? result : hasTouch ? 1 : 0
}
