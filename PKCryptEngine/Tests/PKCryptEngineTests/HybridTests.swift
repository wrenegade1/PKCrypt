// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Warren Zajac
import Testing
import Foundation
import CryptoKit
@testable import PKCryptEngine

/// Quantum-safe hybrid (`.pqc`, PKCRYPT\x04): X25519 + ML-KEM-768. The Swift
/// engine must match pkcrypt_lib and the C++ binary byte for byte on the
/// `.pqpub` key and read/write each other's containers. ML-KEM needs macOS 26.
@Suite("Quantum-safe hybrid (.pqc)")
struct HybridTests {

    // Known-answer vectors shared with tests/test_hybrid.py (seed = bytes(range(32))).
    static let katSeed = Data(0 ..< 32)
    static let katMLKEMSeedHex =
        "6034a0011c3df85a057959339b642feac9f534bd743271a9ff1086b5b4b1b467"
        + "7d58362b38d901fcaff2408678a4270bb327ffa1a8de89caaa25a44cf65bff72"
    static let katHybridPubSHA256 = "62e4af931bef6431b9f55ff4288e0428cf741d6c07c3907da1c531935d734534"

    static let fixtureKey = Fixtures.privateKey
    static let fixturePriv = Fixtures.privateKeyURL

    static var cppHasMLKEM: Bool {
        guard let bin = CppOracle.bin, CppOracle.isAvailable else { return false }
        return OracleShell.run(executable: bin, arguments: ["version"], env: [:])
            .output.contains("ML-KEM-768): yes")
    }

    static func pqpub(for key: PrivateKeyMaterial, comment: String? = nil) throws -> HybridPublicKeyMaterial {
        let line = try KeyMaterial.hybridPublicKeyLine(for: key, comment: comment)
        return try KeyMaterial.parseHybridPublic(Data(line.utf8))
    }

    static func randomKey() -> PrivateKeyMaterial {
        let k = Curve25519.Signing.PrivateKey()
        return PrivateKeyMaterial(seed: k.rawRepresentation, ed25519Public: k.publicKey.rawRepresentation)
    }

    static func write(_ data: Data, _ url: URL) -> URL {
        try! data.write(to: url)
        return url
    }

    @Test("ML-KEM seed derivation matches the known-answer vector")
    func mlkemSeedKAT() {
        #expect(KeyMaterial.mlkemSeed(fromEd25519Seed: Self.katSeed).hexString == Self.katMLKEMSeedHex)
    }

    @Test("the .pqpub key matches the known-answer vector and parses back",
          .enabled(if: KeyMaterial.quantumSafeAvailable))
    func pqpubKAT() throws {
        let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: Self.katSeed).publicKey.rawRepresentation
        let key = PrivateKeyMaterial(seed: Self.katSeed, ed25519Public: ed)
        let line = try KeyMaterial.hybridPublicKeyLine(for: key, comment: "kat")
        let parts = line.split(separator: " ")
        #expect(parts[0] == "pkcrypt-hybrid-v1" && line.hasSuffix(" kat\n"))
        let blob = Data(base64Encoded: String(parts[1]))!
        #expect(Data(SHA256.hash(data: blob)).hexString == Self.katHybridPubSHA256)
        let parsed = try KeyMaterial.parseHybridPublic(Data(line.utf8))
        #expect(parsed.ed25519Public == ed && parsed.mlkemPublic.count == 1184)
    }

    @Test("Swift encrypt -> Swift decrypt round-trips at 0 / 1 / 1 MiB+1 bytes",
          .enabled(if: KeyMaterial.quantumSafeAvailable),
          arguments: [0, 1, (1 << 20) + 1])
    func roundTrip(size: Int) async throws {
        let s = Scratch(); defer { s.cleanup() }
        let input = Self.write(Data((0 ..< size).map { UInt8(($0 * 7 + 3) & 0xFF) }),
                               s.dir.appendingPathComponent("in"))
        let pq = try Self.pqpub(for: Self.fixtureKey)
        let enc = await PKCryptEngine.encrypt(fileURL: input, recipient: .hybrid(pq),
                                              destinationURL: s.container)
        #expect((try? enc.get()) != nil)
        let raw = try Data(contentsOf: s.container)
        #expect(Array(raw.prefix(8)) == ContainerCodec.magicHybrid)
        #expect(raw.count == HybridHeader.headerSize(nonceLen: 12) + size
                + max(1, (size + (1 << 20) - 1) / (1 << 20)) * 16)
        let dec = await PKCryptEngine.decrypt(containerURL: s.container,
                                              privateKey: .ed25519(Self.fixtureKey),
                                              destinationURL: s.output)
        #expect((try? dec.get()) != nil)
        #expect(try Data(contentsOf: s.output) == Data(contentsOf: input))
    }

    @Test("a wrong key or a tampered header is a generic authFailure, nothing published",
          .enabled(if: KeyMaterial.quantumSafeAvailable))
    func rejections() async throws {
        let s = Scratch(); defer { s.cleanup() }
        let input = Self.write(Data("secret".utf8), s.dir.appendingPathComponent("in"))
        let pq = try Self.pqpub(for: Self.fixtureKey)
        _ = await PKCryptEngine.encrypt(fileURL: input, recipient: .hybrid(pq), destinationURL: s.container)

        let wrong = await PKCryptEngine.decrypt(containerURL: s.container, privateKey: .ed25519(Self.randomKey()),
                                                destinationURL: s.output)
        #expect(wrong == .failure(.authFailure))

        for offset in [20, 42 + 500, 42 + 1087] {          // eph_pub, inside kem_ct
            var raw = try Data(contentsOf: s.container)
            raw[offset] ^= 0x01
            let t = Self.write(raw, s.dir.appendingPathComponent("t\(offset).pqc"))
            let r = await PKCryptEngine.decrypt(containerURL: t, privateKey: .ed25519(Self.fixtureKey),
                                                destinationURL: s.dir.appendingPathComponent("o\(offset)"))
            #expect(r == .failure(.authFailure))
        }
        #expect(!FileManager.default.fileExists(atPath: s.output.path))
    }

    @Test("a .pqc file with an RSA key is a typed mismatch, not authFailure",
          .enabled(if: KeyMaterial.quantumSafeAvailable))
    func rsaKeyMismatch() async throws {
        let s = Scratch(); defer { s.cleanup() }
        let input = Self.write(Data("x".utf8), s.dir.appendingPathComponent("in"))
        _ = await PKCryptEngine.encrypt(fileURL: input, recipient: .hybrid(try Self.pqpub(for: Self.fixtureKey)),
                                        destinationURL: s.container)
        let r = await PKCryptEngine.decrypt(containerURL: s.container,
                                            privateKey: .rsa(Fixtures.rsa2048Material),
                                            destinationURL: s.output)
        guard case .failure(.unsupportedFormat) = r else {
            Issue.record("expected unsupportedFormat, got \(r)"); return
        }
    }

    @Test("malformed .pqpub files are keyErrors")
    func malformedPqpub() {
        for text in ["", "pkcrypt-hybrid-v1", "pkcrypt-hybrid-v1 AAAA", "ssh-ed25519 AAAA x"] {
            #expect(throws: EngineError.self) { try KeyMaterial.parseHybridPublic(Data(text.utf8)) }
        }
    }

    @Test("default names: .pqc for quantum-safe, .pkcrypt for classic; decrypt strips both")
    func outputNames() {
        let f = URL(fileURLWithPath: "/tmp/a/report.pdf")
        #expect(SafeOutputPublisher.encryptedOutputPath(for: f, quantumSafe: true).path == "/tmp/a/report.pdf.pqc")
        #expect(SafeOutputPublisher.encryptedOutputPath(for: f).path == "/tmp/a/report.pdf.pkcrypt")
        #expect(SafeOutputPublisher.decryptedOutputPath(for: URL(fileURLWithPath: "/tmp/a/r.pdf.pqc")).path == "/tmp/a/r.pdf")
        #expect(SafeOutputPublisher.decryptedOutputPath(for: URL(fileURLWithPath: "/tmp/a/r.pdf.pkcrypt")).path == "/tmp/a/r.pdf")
    }

    // MARK: - Interop with the C++ binary (needs a build with ML-KEM)

    @Test("Swift's .pqpub is byte-identical to `pkcrypt pq-pubkey`",
          .enabled(if: KeyMaterial.quantumSafeAvailable && HybridTests.cppHasMLKEM))
    func pqpubMatchesCpp() throws {
        let s = Scratch(); defer { s.cleanup() }
        let out = s.dir.appendingPathComponent("cpp.pqpub")
        let r = CppOracle.run(["pq-pubkey", Self.fixturePriv.path, out.path])
        guard case .success = r else { Issue.record("pq-pubkey failed: \(r)"); return }
        let cpp = try String(contentsOf: out, encoding: .utf8)
        let comment = cpp.split(separator: " ").dropFirst(2).joined(separator: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let swift = try KeyMaterial.hybridPublicKeyLine(for: Self.fixtureKey,
                                                        comment: comment.isEmpty ? nil : comment)
        #expect(swift == cpp)
    }

    @Test("C++ .pqc -> Swift decrypts, and Swift .pqc -> C++ decrypts",
          .enabled(if: KeyMaterial.quantumSafeAvailable && HybridTests.cppHasMLKEM))
    func cppInterop() async throws {
        let s = Scratch(); defer { s.cleanup() }
        let payload = Data((0 ..< ((1 << 20) + 1)).map { UInt8(($0 * 7 + 3) & 0xFF) })
        let input = Self.write(payload, s.dir.appendingPathComponent("in"))
        let pqpubURL = s.dir.appendingPathComponent("k.pqpub")
        try KeyMaterial.hybridPublicKeyLine(for: Self.fixtureKey, comment: nil)
            .write(to: pqpubURL, atomically: true, encoding: .utf8)

        // C++ encrypts -> Swift decrypts.
        let c2s = s.dir.appendingPathComponent("c2s.pqc")
        guard case .success = CppOracle.run(["encrypt", pqpubURL.path, input.path, c2s.path]) else {
            Issue.record("C++ encrypt failed"); return
        }
        let out1 = s.dir.appendingPathComponent("out1")
        let d = await PKCryptEngine.decrypt(containerURL: c2s, privateKey: .ed25519(Self.fixtureKey),
                                            destinationURL: out1)
        #expect((try? d.get()) != nil)
        #expect(try Data(contentsOf: out1) == payload)

        // Swift encrypts -> C++ decrypts.
        let s2c = s.dir.appendingPathComponent("s2c.pqc")
        let e = await PKCryptEngine.encrypt(fileURL: input,
                                            recipient: .hybrid(try KeyMaterial.parseHybridPublic(Data(contentsOf: pqpubURL))),
                                            destinationURL: s2c)
        #expect((try? e.get()) != nil)
        let out2 = s.dir.appendingPathComponent("out2")
        guard case .success = CppOracle.run(["decrypt", Self.fixturePriv.path, s2c.path, out2.path]) else {
            Issue.record("C++ decrypt of a Swift .pqc failed"); return
        }
        #expect(try Data(contentsOf: out2) == payload)
    }
}
