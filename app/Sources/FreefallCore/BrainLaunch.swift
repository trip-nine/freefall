import Foundation

/// Pure logic for starting the local brain from the app: which provider spec,
/// which keys, which command, and what to tell the user when it fails.
/// The process itself lives in FreefallClient/BrainProcess.swift.
public enum BrainLaunch {
    /// A provider the app offers, with the brain's vendor prefix and key name.
    public struct Provider: Equatable, Sendable {
        public let name: String  // shown in the UI and stored in UserDefaults
        public let vendor: String  // brain spec prefix
        public let keyAccount: String?  // Keychain account = env var name
        public let defaultModel: String
        public let keyHint: String  // where to get a key, plain words
        /// Replays a fixed script without looking at the screen: dry run only.
        public var scripted: Bool { vendor == "fake" }
    }

    /// The mode a session really gets. The Demo model is always a dry run (its
    /// script would click and type blindly), and Drive needs consent.
    public static func effectiveMode(requested: InputMode, provider name: String, driveConsent: Bool) -> InputMode {
        if provider(named: name).scripted { return .dryRun }
        if requested == .drive && !driveConsent { return .background }
        return requested
    }

    public static let providers: [Provider] = [
        Provider(name: "OpenRouter", vendor: "openrouter", keyAccount: "OPENROUTER_API_KEY",
                 defaultModel: "google/gemini-3.1-flash-lite", keyHint: "One key for many models: openrouter.ai/keys"),
        Provider(name: "OpenAI", vendor: "openai", keyAccount: "OPENAI_API_KEY",
                 defaultModel: "gpt-6-luna", keyHint: "platform.openai.com/api-keys"),
        Provider(name: "Anthropic", vendor: "anthropic", keyAccount: "ANTHROPIC_API_KEY",
                 defaultModel: "claude-haiku-5-5", keyHint: "console.anthropic.com/settings/keys"),
        Provider(name: "Gemini", vendor: "gemini", keyAccount: "GEMINI_API_KEY",
                 defaultModel: "gemini-3.1-flash-lite", keyHint: "aistudio.google.com/apikey"),
        Provider(name: "Local", vendor: "ollama", keyAccount: nil,
                 defaultModel: "qwen2.5vl:7b", keyHint: "Runs on this Mac with Ollama, no key needed"),
        Provider(name: "Demo", vendor: "fake", keyAccount: nil,
                 defaultModel: "demo", keyHint: "A scripted model for a first look: no key, no network"),
    ]

    /// Every Keychain account the brain may read (passed to it as env vars).
    public static var keyAccounts: [String] { providers.compactMap(\.keyAccount) }

    public static func provider(named name: String) -> Provider {
        providers.first { $0.name.lowercased() == name.lowercased() } ?? providers[0]
    }

    /// "OpenRouter" + "google/gemini-3.1-flash-lite" -> "openrouter:google/gemini-3.1-flash-lite".
    public static func spec(provider name: String, model: String) -> String {
        let p = provider(named: name)
        let m = model.trimmingCharacters(in: .whitespacesAndNewlines)
        return "\(p.vendor):\(m.isEmpty ? p.defaultModel : m)"
    }

    /// Host and port when the brain URL points at this Mac (the only case the app starts a brain).
    public static func localEndpoint(_ urlString: String) -> (host: String, port: Int)? {
        guard let u = URL(string: urlString), let host = u.host?.lowercased(),
              ["127.0.0.1", "localhost", "::1"].contains(host) else { return nil }
        return (host == "localhost" ? "127.0.0.1" : host, u.port ?? 8765)
    }

    /// Where `make app` / `scripts/install.sh` recorded the brain.
    public struct Install: Codable, Equatable, Sendable {
        public var python: String?
        public var root: String?
        public init(python: String? = nil, root: String? = nil) {
            self.python = python
            self.root = root
        }
    }

    public struct Command: Equatable, Sendable {
        public var executable: String
        public var arguments: [String]
    }

    public enum LaunchError: Error, Equatable {
        case notInstalled
    }

    /// The repo root when the app runs from `<root>/app/build/Freefall.app`.
    public static func rootNextTo(bundlePath: String) -> String {
        URL(fileURLWithPath: bundlePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().path
    }

    /// Pick the command: recorded venv Python, then the venv next to the app,
    /// then `uv run` in the repo. `exists` is injected for tests.
    public static func command(install: Install?, bundlePath: String, uvCandidates: [String],
                               host: String, port: Int, providerSpec: String,
                               exists: (String) -> Bool) throws -> Command {
        let serve = ["-m", "freefall.cli", "serve", "--host", host, "--port", String(port), "--provider", providerSpec]
        let nearRoot = rootNextTo(bundlePath: bundlePath)
        let roots = [install?.root, nearRoot].compactMap { $0 }.filter { exists($0 + "/pyproject.toml") }
        let pythons = [install?.python] + roots.map { $0 + "/.venv/bin/python" }
        if let py = pythons.compactMap({ $0 }).first(where: exists) {
            return Command(executable: py, arguments: serve)
        }
        if let root = roots.first, let uv = uvCandidates.first(where: exists) {
            return Command(executable: uv, arguments: ["run", "--quiet", "--project", root, "python"] + serve)
        }
        throw LaunchError.notInstalled
    }

    public static let notInstalledMessage =
        "Freefall could not find its brain. In the Freefall folder, run: make app"

    /// Turn the tail of the brain's log into one plain sentence.
    public static func explain(logTail: String, port: Int) -> String {
        let t = logTail
        if t.contains("No module named") || t.contains("ModuleNotFoundError") {
            return "The brain's Python setup is incomplete. In the Freefall folder, run: make app"
        }
        if t.contains("already in use") || t.contains("Address already in use") || t.contains("Errno 48") {
            return "Port \(port) is taken by another program. Quit it, or change the brain URL in Settings."
        }
        if t.contains("brain.token must be private") {
            return "The brain's token file is readable by others. Run: chmod 600 ~/.freefall/brain.token"
        }
        if t.contains("must be private") {
            return "The folder ~/.freefall is shared with other users. Run: chmod 700 ~/.freefall"
        }
        if t.contains("requires a different Python") || t.contains("SyntaxError") {
            return "The brain needs Python 3.11 or newer. Run: make app"
        }
        let last = t.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.last { !$0.isEmpty }
        if let last, !last.isEmpty {
            return "The brain stopped: \(last.prefix(160))"
        }
        return "The brain did not start. See ~/Library/Logs/Freefall/brain.log"
    }
}
