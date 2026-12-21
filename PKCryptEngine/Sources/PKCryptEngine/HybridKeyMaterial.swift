// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Warren Zajac
import Foundation
import CryptoKit

/// A quantum-safe hybrid recipient key: the `.pqpub` file
/// (`pkcrypt-hybrid-v1 <base64(ed25519_pub(32) || mlkem768_ek(1184))> [comment]`).
public struct HybridPublicKeyMaterial: Sendable, Equatable {
    public let ed25519Public: Data   // 32 bytes
    public let mlkemPublic: Data     // 1184-byte ML-KEM-768 encapsulation key
    public init(ed25519Public: Data, mlkemPublic: Data) {
        self.ed25519Public = ed25519Public
        self.mlkemPublic = mlkemPublic
    }
}

/// Quantum-safe hybrid (X25519 + ML-KEM-768, NIST FIPS 203) key handling,
/// byte-compatible with pkcrypt_lib/core.py and the C++ binary.
///
/// The recipient's ML-KEM-768 keypair is derived from their Ed25519 seed:
/// `mlkem_seed(64) = HKDF-SHA256(ikm: seed, salt: "PKCrypt", info: "PKCrypt/v4/mlkem768-seed")`,
/// so decryption needs only the usual OpenSSH Ed25519 private key. ML-KEM comes
/// from CryptoKit, which provides it on macOS 26 and later.
extension KeyMaterial {

    /// True when this macOS provides ML-KEM-768 (CryptoKit, macOS 26+).
    public static var quantumSafeAvailable: Bool {
        if #available(macOS 26, *) { return true }
        return false
    }

    static let quantumSafeUnavailable = EngineError.unsupportedFormat(
        "quantum-safe (.pqc) files need macOS 26 or later")

    /// The 64-byte ML-KEM-768 seed (d || z) for an Ed25519 private seed.
    public static func mlkemSeed(fromEd25519Seed seed: Data) -> Data {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: seed),
                               salt: ContainerCodec.hkdfSalt,
                               info: ContainerCodec.hkdfInfoMLKEMSeed,
                               outputByteCount: 64)
            .withUnsafeBytes { Data($0) }
    }

    @available(macOS 26, *)
    static func mlkemPrivate(fromEd25519Seed seed: Data) throws -> MLKEM768.PrivateKey {
        do {
            return try MLKEM768.PrivateKey(seedRepresentation: mlkemSeed(fromEd25519Seed: seed),
                                           publicKey: nil)
        } catch {
            throw EngineError.authFailure
        }
    }

    /// Parse a `.pqpub` file. Malformed input is a pre-crypto `keyError`.
    public static func parseHybridPublic(_ fileData: Data) throws -> HybridPublicKeyMaterial {
        let parts = String(decoding: fileData, as: UTF8.self)
            .split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" })
        guard parts.count >= 2, parts[0] == ContainerCodec.hybridPublicKeyType,
              let blob = Data(base64Encoded: String(parts[1])),
              blob.count == ContainerCodec.ephPubBytes + ContainerCodec.mlkemPublicBytes else {
            throw EngineError.keyError("could not parse quantum-safe public key: corrupt or truncated")
        }
        let ed = Data(blob.prefix(ContainerCodec.ephPubBytes))
        guard (try? Curve25519.Signing.PublicKey(rawRepresentation: ed)) != nil else {
            throw EngineError.keyError("could not parse quantum-safe public key: corrupt or truncated")
        }
        return HybridPublicKeyMaterial(ed25519Public: ed,
                                       mlkemPublic: Data(blob.suffix(ContainerCodec.mlkemPublicBytes)))
    }

    /// The `.pqpub` text (one line, newline-terminated) for an Ed25519 private
    /// key: identical, byte for byte, to `pkcrypt pq-pubkey`.
    public static func hybridPublicKeyLine(for key: PrivateKeyMaterial, comment: String?) throws -> String {
        guard #available(macOS 26, *) else { throw quantumSafeUnavailable }
        let ek = try mlkemPrivate(fromEd25519Seed: key.seed).publicKey.rawRepresentation
        var line = ContainerCodec.hybridPublicKeyType + " " + (key.ed25519Public + ek).base64EncodedString()
        if let comment, !comment.isEmpty { line += " " + comment }
        return line + "\n"
    }

    /// The 32-byte hybrid file key (matches core.py `_derive_hybrid_key`):
    /// HKDF-SHA256(ikm: ss_x || ss_kem, salt: "PKCrypt",
    ///             info: HKDF_INFO_V4 || eph_pub || recipient_x || kem_ct || SHA-256(ek)).
    static func deriveHybridKey(x25519Shared: Data, mlkemShared: Data, ephemeralPublicKey: Data,
                                recipientXPublic: Data, kemCiphertext: Data, mlkemPublic: Data) -> Data {
        let info = ContainerCodec.hkdfInfoV4 + ephemeralPublicKey + recipientXPublic
            + kemCiphertext + Data(SHA256.hash(data: mlkemPublic))
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: x25519Shared + mlkemShared),
                                      salt: ContainerCodec.hkdfSalt, info: info, outputByteCount: 32)
            .withUnsafeBytes { Data($0) }
    }
}
