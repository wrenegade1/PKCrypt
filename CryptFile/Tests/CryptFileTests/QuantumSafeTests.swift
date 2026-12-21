// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Warren Zajac
import XCTest
@testable import CryptFile
import PKCryptEngine

/// Quantum-safe by default in the app: a `.pqpub` key makes a `.pqc` file; a
/// plain Ed25519 / RSA key is refused until the user opts in to a classic
/// `.pkcrypt` file; a recipient can make their `.pqpub` from their private key;
/// and `.pqc` files decrypt with the usual Ed25519 private key.
@MainActor
final class QuantumSafeTests: XCTestCase {

    private var scratch: URL!

    override func setUp() async throws {
        scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("qs-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: scratch)
    }

    private var privateKey: CryptPrivateKey {
        get throws { try KeySelection.detectAndParsePrivate(TestFixtures.privateKeyData) }
    }

    private func pqpubData() throws -> Data {
        let vm = WorkflowViewModel()
        vm.selectPrivateKey(try privateKey, summary: nil, fileName: "ed25519_fixture")
        return Data(try vm.quantumSafePublicKeyText().get().utf8)
    }

    private func readyEncryptModel(recipient: CryptRecipient) -> WorkflowViewModel {
        let vm = WorkflowViewModel()
        vm.setMode(.encrypt)
        let input = scratch.appendingPathComponent("report.txt")
        try? Data("quarterly numbers".utf8).write(to: input)
        vm.setInput(input)
        vm.setDestination(OutputPath.destination(encrypting: input, quantumSafe: true))
        vm.selectRecipient(recipient, summary: nil)
        return vm
    }

    func testPqpubKeyIsDetectedAsQuantumSafe() throws {
        try XCTSkipUnless(PKCryptEngine.supportsQuantumSafe, "needs macOS 26")
        let recipient = try KeySelection.detectAndParsePublic(try pqpubData())
        XCTAssertTrue(recipient.isQuantumSafe)
        XCTAssertTrue(KeySelection.fingerprint(of: try pqpubData()).hasPrefix("SHA256:"))
    }

    func testPlainKeyIsBlockedUntilClassicIsAllowed() throws {
        let plain = try KeySelection.detectAndParsePublic(TestFixtures.publicKeyData)
        let vm = readyEncryptModel(recipient: plain)
        XCTAssertFalse(vm.canRun, "a plain key must be refused by default")
        XCTAssertNotNil(vm.encryptBlockedReason)
        XCTAssertEqual(vm.destination?.pathExtension, "pkcrypt")

        vm.allowClassic = true
        XCTAssertTrue(vm.canRun)
        XCTAssertEqual(vm.destination?.pathExtension, "pkcrypt")

        // The opt-out is per key: choosing another key resets it.
        vm.selectRecipient(plain, summary: nil)
        XCTAssertFalse(vm.allowClassic)
        XCTAssertFalse(vm.canRun)
    }

    func testQuantumSafeKeyRunsAndDefaultsToPqc() throws {
        try XCTSkipUnless(PKCryptEngine.supportsQuantumSafe, "needs macOS 26")
        let vm = readyEncryptModel(recipient: try KeySelection.detectAndParsePublic(try pqpubData()))
        XCTAssertTrue(vm.canRun)
        XCTAssertNil(vm.encryptBlockedReason)
        XCTAssertEqual(vm.destination?.pathExtension, "pqc")
    }

    func testRefusalHelpExplainsHowToMakeAPqpub() {
        let ed = EncryptView.notQuantumSafeHelp(isRSA: false)
        XCTAssertTrue(ed.contains("pkcrypt pq-pubkey ~/.ssh/id_ed25519"))
        XCTAssertTrue(ed.contains("Create Quantum-Safe Public Key"))
        XCTAssertTrue(EncryptView.notQuantumSafeHelp(isRSA: true).contains("ssh-keygen -t ed25519"))
    }

    func testRSAPrivateKeyCannotMakeAPqpub() throws {
        let vm = WorkflowViewModel()
        vm.selectPrivateKey(try KeySelection.detectAndParsePrivate(TestFixtures.rsaPrivateData), summary: nil)
        guard case .failure(.keyError) = vm.quantumSafePublicKeyText() else {
            return XCTFail("an RSA key must not produce a .pqpub")
        }
    }

    /// End to end through the engine facade, as the app runs it.
    func testPqcRoundTripThroughTheFacade() async throws {
        try XCTSkipUnless(PKCryptEngine.supportsQuantumSafe, "needs macOS 26")
        let recipient = try KeySelection.detectAndParsePublic(try pqpubData())
        let input = scratch.appendingPathComponent("photo.jpg")
        try Data((0 ..< 70_000).map { UInt8($0 & 0xFF) }).write(to: input)
        let container = OutputPath.destination(encrypting: input, quantumSafe: true)
        XCTAssertEqual(container.lastPathComponent, "photo.jpg.pqc")

        let enc = await PKCryptEngine.encrypt(fileURL: input, recipient: recipient, destinationURL: container)
        XCTAssertNoThrow(try enc.get())

        let output = scratch.appendingPathComponent("restored.jpg")
        let dec = await PKCryptEngine.decrypt(containerURL: container, privateKey: try privateKey,
                                              destinationURL: output)
        XCTAssertNoThrow(try dec.get())
        XCTAssertEqual(try Data(contentsOf: output), try Data(contentsOf: input))
        XCTAssertEqual(OutputPath.destination(decrypting: container).lastPathComponent, "photo.jpg")
    }
}
