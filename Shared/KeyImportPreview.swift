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
    /// Whether the keyring already holds this key: importing then updates it.
    let isUpdate: Bool
    /// Different keys you already have for the same addresses.
    let otherKeys: [OtherKey]
}
