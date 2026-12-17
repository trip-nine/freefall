import CryptoKit
import Darwin
import Foundation

/// Mutual authentication with the brain (see src/freefall/server/auth.py).
///
/// The app streams the screen and microphone to the brain and runs every
/// command it sends back, so it must know the brain is really ours, not a
/// program that grabbed the port first. Both sides hold a token:
/// FREEFALL_BRAIN_TOKEN, else ~/.freefall/brain.token (0600, made on first use).
///
/// 1. `session.create` carries a fresh nonce and HMAC(token, "client" + nonce).
/// 2. The brain answers `session.created` with HMAC(token, "brain" + nonce).
/// 3. The client sends nothing else and runs nothing until that proof checks out.
public enum BrainAuth {
    public static let tokenEnv = "FREEFALL_BRAIN_TOKEN"
    public static let tokenFile = "brain.token"

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case invalidToken(String)
        case notPrivate(String)
        case io(String)

        public var description: String {
            switch self {
            case .invalidToken(let w), .notPrivate(let w), .io(let w): return w
            }
        }
    }

    public static func isValid(token t: String) -> Bool {
        t.count >= 32 && t.unicodeScalars.allSatisfy { $0.value >= 0x21 && $0.value <= 0x7E }
    }

    /// 32 random bytes as lowercase hex.
    public static func newNonce() -> String {
        hex(SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })
    }

    public static func clientProof(token: String, nonce: String) -> String {
        mac(token, "freefall-client\n", nonce)
    }

    public static func brainProof(token: String, nonce: String) -> String {
        mac(token, "freefall-brain\n", nonce)
    }

    /// Constant-time check of the brain's answer.
    public static func brainProofMatches(_ proof: String?, token: String, nonce: String) -> Bool {
        guard let proof else { return false }
        let a = Array(proof.utf8), b = Array(brainProof(token: token, nonce: nonce).utf8)
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    /// The shared token: the environment first, else the private token file in `home`.
    public static func token(environment: [String: String] = ProcessInfo.processInfo.environment,
                             home: String = NSHomeDirectory()) throws -> String {
        if let env = environment[tokenEnv]?.trimmingCharacters(in: .whitespacesAndNewlines), !env.isEmpty {
            guard isValid(token: env) else {
                throw Failure.invalidToken("\(tokenEnv) must be 32+ printable ASCII characters with no spaces")
            }
            return env
        }
        let dir = home + "/.freefall"
        if mkdir(dir, 0o700) != 0 && errno != EEXIST { throw Failure.io("Cannot create ~/.freefall") }
        var st = stat()
        guard lstat(dir, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { throw Failure.io("~/.freefall is not a folder") }
        guard st.st_uid == getuid(), st.st_mode & 0o077 == 0 else {
            throw Failure.notPrivate("The folder ~/.freefall is shared with other users. Run: chmod 700 ~/.freefall")
        }
        let path = dir + "/" + tokenFile
        let wfd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        if wfd >= 0 {
            let line = Array((newNonce() + "\n").utf8)
            let n = line.withUnsafeBytes { write(wfd, $0.baseAddress, $0.count) }
            close(wfd)
            if n != line.count { unlink(path); throw Failure.io("Cannot write ~/.freefall/\(tokenFile)") }
        } else if errno != EEXIST {
            throw Failure.io("Cannot create ~/.freefall/\(tokenFile)")
        }
        let rfd = open(path, O_RDONLY | O_NOFOLLOW)
        guard rfd >= 0 else { throw Failure.io("Cannot read ~/.freefall/\(tokenFile)") }
        defer { close(rfd) }
        guard fstat(rfd, &st) == 0, st.st_uid == getuid(), st.st_mode & 0o077 == 0 else {
            throw Failure.notPrivate("~/.freefall/\(tokenFile) is readable by others. Run: chmod 600 ~/.freefall/\(tokenFile)")
        }
        var buf = [UInt8](repeating: 0, count: 512)
        let n = read(rfd, &buf, buf.count)
        guard n > 0 else { throw Failure.io("~/.freefall/\(tokenFile) is empty; delete it to make a new one") }
        let t = String(decoding: buf[0..<n], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValid(token: t) else { throw Failure.invalidToken("~/.freefall/\(tokenFile) is not a valid token; delete it to make a new one") }
        return t
    }

    static func mac(_ token: String, _ label: String, _ nonce: String) -> String {
        let code = HMAC<SHA256>.authenticationCode(for: Data((label + nonce).utf8), using: SymmetricKey(data: Data(token.utf8)))
        return hex(Data(code))
    }

    static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
}
