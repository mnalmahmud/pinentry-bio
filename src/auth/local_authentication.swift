// The Mac's security chip. Apple offers it only to Swift in a way that needs no paid
// account. See local_authentication.rs, which calls these.
//
// They encrypt a small text, which is the key of one saved passphrase. Each time the chip makes
// a new key for that, which only the chip can use, after it asked the person. Encrypting needs
// only the public half, so saving asks nobody.
//
// An "entry" here: the length of the chip's key (2 bytes, big-endian), that key, encrypted by
// the chip for itself, a one-time public key (65 bytes), and the encrypted text.
//
// A quantum computer could work out the secret of those two keys. So from macOS 26 on, the
// text is also encrypted with a secret from ML-KEM, which should resist one. Then the
// entry starts with 0xFF, the chip's second key and what that opens, each after its length.
// The chip uses the second key without asking, so that there is still only one dialog.
import CryptoKit
import Foundation
import LocalAuthentication

typealias ChipKey = SecureEnclave.P256.KeyAgreement.PrivateKey
typealias OneTimeKey = P256.KeyAgreement.PrivateKey

let oneTimeSize = 65
/// No length of the chip's key starts like this.
let quantumMark: UInt8 = 0xFF

// The same numbers as in local_authentication.rs. Anything from 0 up is the length of the result.
let refused = -1
let failed = -2
let unreadable = -3
let missing = -4

struct Problem: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

/// The Keychain has no such item.
struct Missing: Error {}

/// Runs `action` and copies its result to `out`, or the text of its error.
func reply(_ out: UnsafeMutableRawBufferPointer, _ action: () throws -> Data) -> Int {
    do {
        var result = try action()
        defer { result.resetBytes(in: 0..<result.count) }
        guard result.count <= out.count else { throw Problem("it is too long") }
        result.copyBytes(to: out)
        return result.count
    } catch is Missing {
        return missing
    } catch {
        out.copyBytes(from: Data(error.localizedDescription.utf8).prefix(out.count - 1))
        return error is LAError ? failed : unreadable
    }
}

/// `name` is part of what is authenticated, so an entry cannot stand in for another. Both
/// secrets are needed, if there is a second one.
func secret(
    _ shared: SharedSecret, _ quantum: SymmetricKey?, _ oneTime: Data, _ name: Data
) -> SymmetricKey {
    guard let quantum = quantum else {
        return shared.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: oneTime, sharedInfo: name, outputByteCount: 32)
    }
    var both = Data(capacity: 64)
    shared.withUnsafeBytes { both.append(contentsOf: $0) }
    quantum.withUnsafeBytes { both.append(contentsOf: $0) }
    defer { both.resetBytes(in: 0..<both.count) }
    return HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: both), salt: oneTime, info: name,
        outputByteCount: 32)
}

func withLength(_ part: Data) -> Data {
    withUnsafeBytes(of: UInt16(part.count).bigEndian) { Data($0) } + part
}

/// Removes the first `size` bytes, or as many as the two bytes there say.
func take(_ size: Int? = nil, from entry: inout ArraySlice<UInt8>) throws -> Data {
    var wanted = size ?? 0
    if size == nil {
        for byte in try take(2, from: &entry) { wanted = wanted * 256 + Int(byte) }
    }
    guard entry.count >= wanted else { throw Problem("damaged entry") }
    defer { entry = entry.dropFirst(wanted) }
    return Data(entry.prefix(wanted))
}

/// A new secret, and the start of the entry that gives it back. Nothing if this Mac cannot.
func newQuantumSecret() throws -> (secret: SymmetricKey?, start: Data) {
    guard #available(macOS 26.0, *),
        let chip = try? SecureEnclave.MLKEM1024.PrivateKey(accessControl: rule(0))
    else { return (nil, Data()) }
    let made = try chip.publicKey.encapsulate()
    let start =
        Data([quantumMark]) + withLength(chip.dataRepresentation) + withLength(made.encapsulated)
    return (made.sharedSecret, start)
}

func quantumSecret(_ blob: Data, _ encapsulated: Data) throws -> SymmetricKey {
    guard #available(macOS 26.0, *) else { throw Problem("it needs macOS 26") }
    return try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: blob)
        .decapsulate(encapsulated)
}

/// What approving means. The numbers are those of `Rule` in local_authentication.rs.
func rule(_ number: Int32) throws -> SecAccessControl {
    var problem: Unmanaged<CFError>?
    let flags: SecAccessControlCreateFlags
    switch number {
    case 0: flags = .privateKeyUsage
    // Touch ID, an Apple Watch or the account's password.
    case 1: flags = [.privateKeyUsage, .userPresence]
    // Only the fingers of now. Otherwise someone with the password could add their own.
    default: flags = [.privateKeyUsage, .biometryCurrentSet]
    }
    let place = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    guard let rule = SecAccessControlCreateWithFlags(nil, place, flags, &problem) else {
        throw problem?.takeRetainedValue() ?? Problem("macOS gave no reason")
    }
    return rule
}

@_cdecl("pinentry_bio_seal")
public func seal(
    name: UnsafeRawPointer, nameSize: Int, text: UnsafeRawPointer, textSize: Int, approval: Int32,
    quantum: Bool, out: UnsafeMutableRawPointer, outSize: Int
) -> Int {
    reply(UnsafeMutableRawBufferPointer(start: out, count: outSize)) {
        let chip = try ChipKey(accessControl: rule(approval))
        let once = OneTimeKey()
        let oneTime = once.publicKey.x963Representation
        let shared = try once.sharedSecretFromKeyAgreement(with: chip.publicKey)
        let second = try quantum ? newQuantumSecret() : (secret: nil, start: Data())
        let key = secret(shared, second.secret, oneTime, Data(bytes: name, count: nameSize))
        let plain = UnsafeRawBufferPointer(start: text, count: textSize)
        let box = try ChaChaPoly.seal(plain, using: key)
        return second.start + withLength(chip.dataRepresentation) + oneTime + box.combined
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
        var rest = [UInt8](UnsafeRawBufferPointer(start: entry, count: entrySize))[...]
        var second: (blob: Data, encapsulated: Data)?
        if rest.first == quantumMark {
            rest = rest.dropFirst()
            let blob = try take(from: &rest)
            second = (blob, try take(from: &rest))
        }
        let blob = try take(from: &rest)
        let oneTime = try take(oneTimeSize, from: &rest)
        let box = try ChaChaPoly.SealedBox(combined: Data(rest))
        let sender = try P256.KeyAgreement.PublicKey(x963Representation: oneTime)
        do {
            let quantum = try second.map { try quantumSecret($0.blob, $0.encapsulated) }
            let chip = try ChipKey(dataRepresentation: blob, authenticationContext: context)
            let shared = try chip.sharedSecretFromKeyAgreement(with: sender)
            let key = secret(shared, quantum, oneTime, Data(bytes: name, count: nameSize))
            return try ChaChaPoly.open(box, using: key)
        } catch {
            let refusals: [LAError.Code] = [
                .authenticationFailed, .userCancel, .userFallback, .systemCancel, .appCancel,
                .biometryLockout, .biometryNotAvailable,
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

/// Stays the same until a finger is added or removed. An error if Touch ID cannot be used now.
@_cdecl("pinentry_bio_fingers")
public func fingers(out: UnsafeMutableRawPointer, outSize: Int) -> Int {
    reply(UnsafeMutableRawBufferPointer(start: out, count: outSize)) {
        var problem: NSError?
        let context = LAContext()
        guard
            context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &problem),
            let fingers = context.domainState.biometry.stateHash
        else { throw problem ?? Problem("macOS gave no reason") }
        return fingers
    }
}
