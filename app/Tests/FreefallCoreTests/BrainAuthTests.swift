import Darwin
import Foundation
import Testing
@testable import FreefallCore

@Suite struct BrainAuthTests {
    let token = String(repeating: "t", count: 40)
    let nonce = String(repeating: "0123456789abcdef", count: 4)

    /// Same vectors as freefall.server.auth (Python): both sides must agree.
    @Test func proofsMatchThePythonBrain() {
        #expect(BrainAuth.clientProof(token: token, nonce: nonce)
            == "92f78b978376ac898d133a64601b6c6ed3cfbe97b90be8a5abfc4250cf544c62")
        #expect(BrainAuth.brainProof(token: token, nonce: nonce)
            == "098b54694d2d8f780a63ec361488a8b092d643dfe57446d7aae84a42aab1ffd0")
    }

    @Test func onlyTheBrainProofIsAccepted() {
        let good = BrainAuth.brainProof(token: token, nonce: nonce)
        #expect(BrainAuth.brainProofMatches(good, token: token, nonce: nonce))
        // A squatter echoing the client's own proof, guessing, or sending nothing.
        #expect(!BrainAuth.brainProofMatches(BrainAuth.clientProof(token: token, nonce: nonce), token: token, nonce: nonce))
        #expect(!BrainAuth.brainProofMatches(BrainAuth.brainProof(token: "x" + token, nonce: nonce), token: token, nonce: nonce))
        #expect(!BrainAuth.brainProofMatches(nil, token: token, nonce: nonce))
        #expect(!BrainAuth.brainProofMatches("", token: token, nonce: nonce))
    }

    @Test func noncesAreFreshHex() {
        let a = BrainAuth.newNonce(), b = BrainAuth.newNonce()
        #expect(a.count == 64 && a != b)
        #expect(a.allSatisfy { "0123456789abcdef".contains($0) })
    }

    @Test func handshakeFieldsOnTheWire() throws {
        let create = SessionCreate(displays: [], mode: .dryRun, inputBackend: "none", auth: AuthHello(token: token, nonce: nonce))
        let text = try Envelope(type: EventType.sessionCreate, ts: 0, data: try JSONValue.from(create)).encoded()
        #expect(text.contains("\"nonce\":\"\(nonce)\""))
        #expect(text.contains("\"proof\":\"92f78b97"))
        let created = try Envelope.decode(#"{"type":"session.created","id":"e","session":"s","ts":0,"data":{"session":"s","auth_proof":"abc"}}"#)
        #expect(try created.payload(SessionCreated.self).auth_proof == "abc")
    }

    func tempHome() -> String {
        let p = NSTemporaryDirectory() + "ffauth-" + UUID().uuidString
        try? FileManager.default.createDirectory(atPath: p, withIntermediateDirectories: true)
        return p
    }

    @Test func tokenFileIsCreatedPrivateAndReused() throws {
        let home = tempHome()
        let first = try BrainAuth.token(environment: [:], home: home)
        #expect(first.count == 64)
        var st = stat()
        #expect(stat(home + "/.freefall/brain.token", &st) == 0 && st.st_mode & 0o777 == 0o600)
        #expect(stat(home + "/.freefall", &st) == 0 && st.st_mode & 0o777 == 0o700)
        #expect(try BrainAuth.token(environment: [:], home: home) == first)
    }

    @Test func refusesATokenOthersCanRead() throws {
        let home = tempHome()
        _ = try BrainAuth.token(environment: [:], home: home)
        chmod(home + "/.freefall/brain.token", 0o644)
        #expect(throws: BrainAuth.Failure.self) { try BrainAuth.token(environment: [:], home: home) }
        chmod(home + "/.freefall/brain.token", 0o600)
        chmod(home + "/.freefall", 0o755)
        #expect(throws: BrainAuth.Failure.self) { try BrainAuth.token(environment: [:], home: home) }
    }

    @Test func environmentTokenWinsAndIsValidated() throws {
        #expect(try BrainAuth.token(environment: [BrainAuth.tokenEnv: token], home: "/nonexistent") == token)
        #expect(throws: BrainAuth.Failure.self) { try BrainAuth.token(environment: [BrainAuth.tokenEnv: "short"], home: "/nonexistent") }
    }

    @Test func explainsAPublicTokenFile() {
        let why = BrainLaunch.explain(logTail: "PermissionError: ~/.freefall/brain.token must be private (0600)", port: 8765)
        #expect(why.contains("chmod 600 ~/.freefall/brain.token"))
    }
}
