// KeyImportPreview.swift
// Shared — add to both MailGPG and MailGPGExtension targets

/// What Manage Keys shows about a key before it is imported.
struct KeyImportPreview: Codable, Equatable {
    /// A key already in the keyring that carries one of the new key's addresses.
    struct OtherKey: Codable, Hashable {
        let keyID: String
        let address: String
    }

    let key: KeyInfo
    /// Every address on the key, as written. `KeyInfo.emails` leaves out those
    /// of an expired key and those that can't be matched.
    let addresses: [String]
    /// Whether the keyring already holds this key: importing then updates it.
    let isUpdate: Bool
    /// Different keys you already have for the same addresses.
    let otherKeys: [OtherKey]
}
