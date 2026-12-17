import AppKit
import Foundation
import FreefallCore

public struct SessionConfig {
    public var brainURL = URL(string: Freefall.defaultBrainURL)!
    public var mode: InputMode = .dryRun
    public var driveConsent = false
    public var targetApp: String?
    public var capture = CaptureOptions()
    public var captureEnabled = true
    /// Without an overlay (freefall-client), confirmations are answered by this policy.
    public var autoConfirm: Bool? = nil
    public var staleMs: Double = 1500
    public var flyBeforeActing = true
    /// Stop a running command when the user touches the mouse or keyboard.
    /// nil = by mode: on for drive and dry-run, off for background (the user
    /// keeps working while Freefall acts inside another app; Esc twice still
    /// stops everything).
    public var interruptOnUserInput: Bool? = nil
    public var interruptsOnInput: Bool { interruptOnUserInput ?? (mode != .background) }
    /// Shared secret with the brain. nil = FREEFALL_BRAIN_TOKEN or ~/.freefall/brain.token.
    public var brainToken: String?
    public init() {}
}

/// What the UI (or freefall-client) hears about. All callbacks run on the main queue.
public struct SessionEvents {
    public var log: (String) -> Void = { _ in }
    public var connected: (SessionCreated) -> Void = { _ in }
    public var disconnected: (String) -> Void = { _ in }
    public var label: (LabelUpdated) -> Void = { _ in }
    public var task: (TaskUpdated) -> Void = { _ in }
    public var clock: (ClockReport) -> Void = { _ in }
    public var say: (String) -> Void = { _ in }
    public var error: (ErrorEvent) -> Void = { _ in }
    public var commandDone: (WireCommand, ExecOutcome) -> Void = { _, _ in }
    public var safety: (SafetyEvent, Bool) -> Void = { _, _ in }  // (event, finished)
    public var frame: (CapturedFrame) -> Void = { _ in }
    public init() {}
}

/// The client half of PROTOCOL.md: streams frames up, runs commands down,
/// acknowledges every line, NACKs on user input, releases held input on stop.
public final class ClientSession {
    public let config: SessionConfig
    public var events = SessionEvents()
    public let clock = SessionClock()
    public let executor: Executor
    public let connection: BrainConnection
    public let overlay: OverlayController?
    public private(set) var sessionID: String?
    public private(set) var busy = false
    public private(set) var stopped = false
    var capturer: ScreenCapturer?
    var tap: UserInputTap?
    var history: FrameHistory
    var frames: [UInt32: Mapping] = [:]
    var latest: Mapping?
    private let simulation = Executor(mode: .dryRun)
    private var generation = UUID()
    /// Set once the brain has proved it holds our token. Until then nothing
    /// leaves this Mac (no frames, audio, text or state) and no command runs.
    public private(set) var verified = false
    private var token: String?
    private var nonce: String?

    func backend(for command: WireCommand) -> Executor? {
        guard !stopped else { return nil }
        if command.mode == InputMode.dryRun.rawValue { return simulation }
        guard command.mode == config.mode.rawValue,
              config.mode != .drive || config.driveConsent else { return nil }
        return executor
    }

    var queue: [WireCommand] = []
    var inFlight: WireCommand?
    let work = DispatchQueue(label: "freefall.exec")
    var lastState: ClientState?
    var stateTimer: Timer?

    public init(config: SessionConfig, overlay: OverlayController? = nil) {
        self.config = config
        self.overlay = overlay
        executor = Executor(mode: config.mode, targetApp: config.targetApp, clock: clock)
        connection = BrainConnection(url: config.brainURL)
        history = FrameHistory(staleMs: config.staleMs)
    }

    // MARK: - Lifecycle

    public func start() {
        connection.onOpen = { [weak self] in self?.opened() }
        connection.onEvent = { [weak self] in self?.handle($0) }
        connection.onClose = { [weak self] why in
            guard let self else { return }
            // Closed mid-handshake: almost always a token mismatch (the brain
            // closes with "authentication failed"), so say that in plain words.
            if !self.verified && self.nonce != nil {
                self.events.disconnected(
                    "The brain at \(self.config.brainURL.absoluteString) did not accept this app's token. "
                    + "If you run the brain yourself, give both the same token "
                    + "(~/.freefall/brain.token or FREEFALL_BRAIN_TOKEN).")
            } else {
                self.events.disconnected(why)
            }
            self.close()
        }
        // Connect only after the takeover tap is installed in drive mode.
        let t = UserInputTap(clock: clock)
        let interrupts = config.interruptsOnInput
        t.agentBusy = { [weak self] in
            guard let self, interrupts else { return false }
            return self.busy || !self.executor.held.isEmpty
        }
        t.onDecision = { [weak self] d, _ in
            DispatchQueue.main.async { self?.userInput(d) }
        }
        if !t.start() {
            if config.mode == .drive {
                events.disconnected("Drive requires Input Monitoring")
                return
            }
            events.log("input tap unavailable; user takeover detection is off")
        }
        tap = t
        connection.connect()
        overlay?.model.onStop = { [weak self] in self?.userStop() }
        overlay?.model.onConfirm = { [weak self] id, ok in
            self?.send(EventType.confirmReply, ConfirmReply(confirmID: id, approved: ok))
        }
        installCrashRelease()
    }

    public func close() {
        stopped = true
        connection.onEvent = nil
        connection.onOpen = nil
        connection.onClose = nil
        halt(nack: nil)
        capturer?.stop()
        tap?.stop()
        stateTimer?.invalidate()
        connection.close()
    }

    func opened() {
        let secret: String
        do {
            secret = try config.brainToken ?? BrainAuth.token()
        } catch {
            refuse("Cannot load the brain token: \(error)")
            return
        }
        let hello = AuthHello(token: secret)
        token = secret
        nonce = hello.nonce
        let displays = Displays.all().map(Displays.info)
        let create = SessionCreate(displays: displays, mode: config.mode, inputBackend: executor.inputBackend,
                                   targetApp: config.targetApp, auth: hello)
        var data = (try? JSONValue.from(create)) ?? [:]
        if case .object(var o) = data {
            o["drive_consent"] = .bool(config.driveConsent)
            data = .object(o)
        }
        connection.send(Envelope(type: EventType.sessionCreate, ts: clock.now(), data: data))
        events.log("connected to brain, checking its identity")
    }

    /// The brain proved itself: start streaming.
    func authenticated(_ c: SessionCreated) {
        verified = true
        sessionID = c.session
        events.log("brain verified, mode \(config.mode.rawValue)")
        if config.captureEnabled { startCapture() }
        stateTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in self?.publishState() }
        events.connected(c)
    }

    func refuse(_ why: String) {
        events.log(why)
        events.disconnected(why)
        close()
    }

    func startCapture() {
        let c = ScreenCapturer(options: configCapture(), clock: clock) { [weak self] f in
            DispatchQueue.main.async { self?.sendFrame(f) }
        }
        c.onError = { [weak self] e in DispatchQueue.main.async { self?.events.log(e) } }
        capturer = c
        Task {
            do { try await c.start() } catch {
                await MainActor.run { self.events.log("capture failed: \(error.localizedDescription)") }
            }
        }
    }

    func configCapture() -> CaptureOptions {
        var o = config.capture
        if o.targetApp == nil { o.targetApp = config.targetApp }
        return o
    }

    // MARK: - Outgoing

    func send<T: Encodable>(_ type: String, _ payload: T) {
        guard verified, let data = try? JSONValue.from(payload) else { return }
        connection.send(Envelope(type: type, session: sessionID, ts: clock.now(), data: data))
    }

    public func resumeInput() {
        stopped = false
        tap?.resetKillSwitch()
    }

    public func sendText(_ text: String) {
        resumeInput()
        send(EventType.inputTextAppend, ["text": text])
    }

    public func sendAudio(_ chunk: Data, seq: UInt32) {
        guard verified else { return }
        connection.send(media: MediaFrame(kind: .pcm16, ts: clock.now(), seq: seq, payload: chunk))
    }

    public func endAudio() {
        guard verified else { return }
        connection.send(Envelope(type: EventType.inputAudioEnd, session: sessionID, ts: clock.now(), data: [:]))
    }

    public func taskAction(_ type: String, id: String) { send(type, ["task_id": id]) }

    func sendFrame(_ f: CapturedFrame) {
        guard verified, connection.isOpen else { return }
        connection.send(media: MediaFrame(kind: .jpeg, ts: f.ts, seq: f.seq, payload: f.jpeg))
        send(EventType.mediaFrameMeta, f.meta)
        history.record(seq: f.seq, ts: f.ts, changedRect: f.changedRect)
        frames[f.seq] = f.mapping
        if frames.count > 64, let oldest = frames.keys.min() { frames[oldest] = nil }
        latest = f.mapping
        events.frame(f)
    }

    func publishState() {
        let front = Apps.frontmost
        let p = Displays.pointer
        guard verified, !busy else { return }
        let s = ClientState(held: executor.held.names, frontmostApp: front?.localizedName, pointerX: p.x.rounded(), pointerY: p.y.rounded())
        // Only on change, and the pointer only coarsely, to keep traffic low.
        var coarse = s
        coarse.pointer = .init(x: (p.x / 50).rounded() * 50, y: (p.y / 50).rounded() * 50)
        guard coarse != lastState else { return }
        lastState = coarse
        var data = (try? JSONValue.from(s)) ?? [:]
        if case .object(var o) = data {
            o["drive_consent"] = .bool(config.driveConsent)
            data = .object(o)
        }
        connection.send(Envelope(type: EventType.clientState, session: sessionID, ts: clock.now(), data: data))
    }

    // MARK: - Incoming

    func handle(_ env: Envelope) {
        // Nothing from an unverified brain is acted on: no commands, no
        // confirmations, no overlay text. Only its proof is read.
        guard verified || env.type == EventType.sessionCreated else {
            events.log("ignored \(env.type) before the brain proved itself")
            return
        }
        switch env.type {
        case EventType.sessionCreated:
            guard !verified else { return }
            guard let c = try? env.payload(SessionCreated.self), let token, let nonce,
                  BrainAuth.brainProofMatches(c.auth_proof, token: token, nonce: nonce)
            else {
                refuse("The brain at \(config.brainURL.absoluteString) could not prove it is yours. "
                       + "Another program may be using that port, or its token differs from ~/.freefall/brain.token.")
                return
            }
            authenticated(c)
        case EventType.labelUpdated:
            if let l = try? env.payload(LabelUpdated.self) {
                if l.label == "Paused" || l.label == "Listening" { halt(nack: nil) }
                overlay?.model.setLabel(l.label, detail: l.detail)
                events.label(l)
            }
        case EventType.commands:
            if let c = try? env.payload(CommandsEvent.self) {
                queue += c.cmds.map { var w = $0; if w.frame_seq == nil { w.frame_seq = c.frame_seq }; return w }
                pump()
            }
        case EventType.safetyStarted, EventType.safetyFinished:
            if let s = try? env.payload(SafetyEvent.self) {
                events.safety(s, env.type == EventType.safetyFinished)
                if s.outcome == "block" { overlay?.model.showError(s.reason.map { String($0.prefix(40)) } ?? "Blocked for safety") }
            }
        case EventType.confirmRequest:
            if let r = try? env.payload(ConfirmRequest.self) { confirm(r) }
        case EventType.inkDraw:
            if let i = try? env.payload(InkDraw.self) { ink(i) }
        case EventType.say:
            if let s = try? env.payload(SayEvent.self) {
                overlay?.model.say(s.text)
                events.say(s.text)
            }
        case EventType.taskUpdated:
            if let t = try? env.payload(TaskUpdated.self) {
                if t.state == "done", overlay?.model.state != .error { overlay?.model.set(state: .done) }
                events.task(t)
            }
        case EventType.clockReport:
            if let c = try? env.payload(ClockReport.self) { events.clock(c) }
        case EventType.error:
            if let e = try? env.payload(ErrorEvent.self) {
                overlay?.model.showError(e.message)
                events.error(e)
            }
        default:
            events.log("unhandled event \(env.type)")
        }
    }

    func confirm(_ r: ConfirmRequest) {
        if let o = overlay {
            o.model.requestConfirm(id: r.confirm_id, summary: r.summary, countdown: min(r.countdown_s, 10))
        } else {
            let ok = config.autoConfirm ?? false
            events.log("confirmation \(ok ? "approved" : "denied") by --confirm policy")
            send(EventType.confirmReply, ConfirmReply(confirmID: r.confirm_id, approved: ok))
        }
    }

    func ink(_ i: InkDraw) {
        guard let o = overlay, let m = latest else { return }
        let x = i.params["x"]?.double ?? 0, y = i.params["y"]?.double ?? 0
        let w = i.params["w"]?.double ?? i.params["r"].map { ($0.double ?? 10) * 2 } ?? 40
        let h = i.params["h"]?.double ?? w
        let a = m.toGlobal(x, y), b = m.toGlobal(x + w, y + h)
        let color = Theme.Palette.canopy
        o.model.draw(.init(shape: i.shape, rect: CGRect(x: a.x, y: a.y, width: b.x - a.x, height: b.y - a.y), color: color,
                           until: BuddyModel.now + Double(i.ttl_ms ?? 1200) / 1000, text: i.params["text"]?.string))
    }

    // MARK: - Commands

    /// Run queued commands one at a time; acknowledge each.
    func pump() {
        guard inFlight == nil, !queue.isEmpty else { return }
        let cmd = queue.removeFirst()
        inFlight = cmd
        busy = true
        guard let backend = backend(for: cmd) else {
            finish(cmd, ExecOutcome(ok: false, error: "mode_unavailable", via: "none"))
            return
        }
        let ticket = generation
        let mapping = cmd.frame_seq.flatMap { frames[$0] } ?? latest
        let parsed = CommandParser.parse(cmd.line, width: mapping?.shotW, height: mapping?.shotH)
        guard let p = parsed, let command = p.command else {
            var reason = "unparsed"
            if case .rejected(let r)? = parsed?.result { reason = r }
            finish(cmd, ExecOutcome(ok: false, error: "bad_command: \(reason)", via: "none"))
            return
        }
        if let pt = command.point, history.isStale(seq: cmd.frame_seq, now: clock.now(), point: pt) {
            finish(cmd, ExecOutcome(ok: false, error: "stale_target", via: "none"))
            return
        }
        // Never block the serial input queue (and therefore Stop) on a wait.
        if case .wait(let ms) = command {
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(ms)) { [weak self] in
                guard let self, self.generation == ticket else { return }
                self.finish(cmd, ExecOutcome(ok: true, via: "noop", postedAt: self.clock.now()))
            }
            return
        }
        // The Drop flies to the target first; the action fires on landing.
        var target: CGPoint?
        if let pt = command.point, let m = mapping {
            let g = m.toGlobal(Double(pt.x), Double(pt.y))
            target = CGPoint(x: g.x, y: g.y)
        }
        let run = { [weak self] in
            guard let self, self.generation == ticket else { return }
            self.work.async {
                let out = backend.execute(command, mapping: mapping)
                DispatchQueue.main.async {
                    if self.generation == ticket { self.finish(cmd, out) }
                }
            }
        }
        if let o = overlay, let t = target, config.flyBeforeActing {
            o.model.fly(to: t) { run() }
        } else {
            run()
        }
    }

    func finish(_ cmd: WireCommand, _ out: ExecOutcome) {
        guard inFlight?.cmd_id == cmd.cmd_id else { return }  // NACKed meanwhile
        inFlight = nil
        busy = !queue.isEmpty
        var obs = out.observedJSON
        if case .object(var o) = obs, !out.planned.isEmpty, config.mode == .dryRun {
            o["planned"] = .array(out.planned.prefix(12).map { .string($0.describe) })
            obs = .object(o)
        }
        let r = CommandResult(cmdID: cmd.cmd_id, ok: out.ok, at: out.postedAt ?? clock.now(), error: out.error, observed: obs)
        send(EventType.commandResults, CommandResults(results: [r]))
        events.commandDone(cmd, out)
        if !queue.isEmpty {
            DispatchQueue.main.async { [weak self] in self?.pump() }
        }
    }

    // MARK: - Stop paths

    func userInput(_ d: InputArbiter.Decision) {
        switch d {
        case .ignore: return
        case .interrupt: halt(nack: .userInput)
        case .killAll:
            halt(nack: .escape)
            stopped = true
            overlay?.model.set(state: .paused, text: "Stopped")
        }
    }

    public func userStop() {
        stopped = true
        halt(nack: .escape)
    }

    /// Cancel pending work, release held input, tell the brain.
    func halt(nack scope: NackScope?) {
        let ids = ([inFlight] + queue.map { Optional($0) }).compactMap { $0?.cmd_id }
        queue.removeAll()
        inFlight = nil
        busy = false
        generation = UUID()
        let released = work.sync {
            simulation.releaseAll()
            return executor.releaseAll()
        }
        guard let scope else { return }
        if !ids.isEmpty || scope == .escape || !released.isEmpty {
            send(EventType.inputNack, InputNack(scope: scope, cmdIDs: ids, released: released))
            events.log("nack \(scope.rawValue) cmds=\(ids) released=\(released)")
        }
    }

    /// Release held keys and buttons if the process dies with them down.
    func installCrashRelease() {
        ClientSession.current = self
        atexit { ClientSession.current?.executor.releaseAll() }
        for sig in [SIGINT, SIGTERM, SIGHUP] {
            signal(sig) { s in
                ClientSession.current?.executor.releaseAll()
                signal(s, SIG_DFL)
                raise(s)
            }
        }
    }

    nonisolated(unsafe) static weak var current: ClientSession?
}
