// The calls to the login Keychain, for keychain.rs.
import Foundation
import Security

/// `status` as an error, in the words of macOS.
func check(_ status: OSStatus) throws {
    if status == errSecItemNotFound { throw Missing() }
    guard status == errSecSuccess else {
        let text = SecCopyErrorMessageString(status, nil) as String?
        throw Problem(text ?? "error code \(status)")
    }
}

/// The numbers are those of `Action` in keychain.rs. Without a name it means all items.
@_cdecl("pinentry_bio_keychain")
public func keychain(
    action: Int32, service: UnsafePointer<CChar>, name: UnsafePointer<CChar>?,
    entry: UnsafeRawPointer, entrySize: Int, out: UnsafeMutableRawPointer, outSize: Int
) -> Int {
    reply(UnsafeMutableRawBufferPointer(start: out, count: outSize)) {
        var item: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: String(cString: service),
        ]
        if let name = name { item[kSecAttrAccount] = String(cString: name) }
        var found: CFTypeRef?
        switch action {
        case 0:
            item[kSecMatchLimit] = kSecMatchLimitAll
            item[kSecReturnAttributes] = true
            try check(SecItemCopyMatching(item as CFDictionary, &found))
            let items = found as? [[String: Any]] ?? []
            let names = items.compactMap { $0[kSecAttrAccount as String] as? String }
            return Data(names.joined(separator: "\0").utf8)
        case 1:
            item[kSecReturnData] = true
            try check(SecItemCopyMatching(item as CFDictionary, &found))
            guard let data = found as? Data else { throw Problem("macOS gave no data") }
            return data
        case 2:
            item[kSecValueData] = Data(bytes: entry, count: entrySize)
            try check(SecItemAdd(item as CFDictionary, nil))
        default:
            item[kSecMatchLimit] = kSecMatchLimitAll
            try check(SecItemDelete(item as CFDictionary))
        }
        return Data()
    }
}
