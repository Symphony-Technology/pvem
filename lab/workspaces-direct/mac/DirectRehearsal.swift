import Darwin
import Foundation

#if !PVEM_PAIRING_LAB
#error("DirectRehearsal is available only to the isolated pairing lab")
#endif

private enum Refusal: Error { case invariant }
private func requireLab(_ condition: Bool) throws {
    if !condition { throw Refusal.invariant }
}

private struct Fixture: Sendable {
    static let host = "127.0.0.1"
    let binding: PVEMBinding
    let endpoint: PVEMPairEndpoint
    let sshPort: Int
    let code: String

    private static let direct = Data(#"""
        {"daemonStatus":"Connected","peers":{"details":[
          {"netbirdIp":"127.0.0.1","status":"Connected","connectionType":"P2P"}
        ]}}
        """#.utf8)
    private static let relay = Data(#"""
        {"daemonStatus":"Connected","peers":{"details":[
          {"netbirdIp":"127.0.0.1","status":"Connected","connectionType":"Relayed"}
        ]}}
        """#.utf8)

    static func select(_ kind: SavedNetwork.Kind, port: Int) async throws -> PVEMPairEndpoint {
        let candidates: [PVEMPairEndpoint]
        switch kind {
        case .lan:
            var records = PVEMLANRecords()
            let service = "cw-pvem-abcdef"
            records.update(service, addresses: [host], port: port)
            candidates = records.candidates
            records.remove(service)
            try requireLab(records.candidates.isEmpty)
        case .mesh:
            candidates = try PVEMNetBird.candidates(direct)
        default: throw Refusal.invariant
        }
        guard candidates.count == 1, let peer = candidates.first,
              peer.host == host, peer.port == (kind == .lan ? port : 9443) else { throw Refusal.invariant }
        if kind == .lan { return peer }
        // The mesh decoder returns the normal pairing port. Only a disposable
        // loopback listener may substitute the fixture's ephemeral port.
        let target = PVEMPairEndpoint(name: peer.name, host: peer.host, port: port)
        do { try await PVEMNetBird.recheck(target, using: { relay }); throw Refusal.invariant }
        catch PVEMDiscoveryIssue.mesh {}
        try await PVEMNetBird.recheck(target, using: { direct })
        return target
    }

    // Only the coordinator's private pipes can supply the lab inputs.
    init() async throws {
        for fd in [STDIN_FILENO, STDOUT_FILENO] {
            var info = stat()
            try requireLab(fstat(fd, &info) == 0 && (info.st_mode & S_IFMT) == S_IFIFO)
        }
        guard let kind = readLine().flatMap(SavedNetwork.Kind.init(rawValue:)),
              kind == .lan || kind == .mesh,
              let tls = readLine().flatMap(Int.init), let ssh = readLine().flatMap(Int.init),
              (1024...65535).contains(tls), (49152...65535).contains(ssh), tls != ssh,
              let secret = readLine(), secret.wholeMatch(of: /CW1-[A-Za-z0-9_-]{43}/) != nil
        else { throw Refusal.invariant }
        let profile = SavedNetwork(id: "disposable", name: "Synthetic", kind: kind,
                                   provider: kind == .lan ? "lab" : "netbird")
        binding = PVEMBinding(workspace: UUID(), environment: UUID(), stack: UUID(), profile: profile)
        endpoint = try await Self.select(kind, port: tls)
        sshPort = ssh
        code = secret
    }

    func review(_ site: PVEMInvitation) throws {
        let profile = binding.profile
        try requireLab(site.route == .init(kind: profile.kind, provider: profile.provider, host: Self.host, port: sshPort))
        try requireLab(site.site.wholeMatch(of: /cw-direct-[0-9a-f]{10}/) != nil &&
                       site.node == "edge-01" && site.workspace == "lab" && site.environment == "staging" &&
                       site.stack == "demo" && site.change == site.context)
        switch site.grant {
        case "read": try requireLab(site.context == "inventory" && site.device == "lab-read")
        case "session": try requireLab(site.context == "sessions" && site.device == "lab-session")
        default: throw Refusal.invariant
        }
    }
}

// The native signing and SSH routines use their usual short-lived 0700
// directories. Their durable store is replaced with only these two records.
private actor DisposableStore: PVEMEnrollmentBundleStore {
    let bundle: PVEMEnrollmentBundle
    private var records = [String: (PVEMDevice, Data)]()

    init(_ bundle: PVEMEnrollmentBundle) { self.bundle = bundle }

    func list(_ binding: PVEMBinding, purpose: PVEMPurpose) throws -> [PVEMDevice] {
        try requireLab(binding == bundle.binding)
        return records.values.map(\.0).filter { purpose.accepts($0.site.grant) }
    }

    func saveBundleDevice(_ device: PVEMDevice, key: Data) throws {
        try requireLab(device.binding == bundle.binding && records[device.id] == nil &&
                       (device.site == bundle.reader || device.site == bundle.session))
        try PVEMDeviceStore.checkBundleKey(key, for: device)
        records[device.id] = (device, key)
    }

    func forget(_ device: PVEMDevice) throws {
        try requireLab(records[device.id]?.0 == device)
        records[device.id] = nil
    }

    private func call<T: PVEMResult>(_ request: PVEMRequest, _ device: PVEMDevice) throws -> T {
        guard let (stored, key) = records[device.id], stored == device else { throw Refusal.invariant }
        try bundle.validate(pairing: false)
        let frame = try PVEMSSH.send(request, site: device.site, key: key)
        try bundle.validate(pairing: false)
        return try request.decode(frame)
    }

    func verifyReader(_ device: PVEMDevice) throws {
        let row: PVEMInventory = try call(PVEMRequest(.inventory, site: device.site), device)
        try requireLab(row.visible_guests == 2 && row.running == 1 && row.online == 1 && row.quorate == 1)
    }

    func verifySession(_ device: PVEMDevice) throws {
        let row: PVEMManagedSessionReply = try call(PVEMRequest(session: .list, site: device.site), device)
        try requireLab(row.sessions == [])
    }

    func capacity(_ device: PVEMDevice) throws {
        let row: PVEMCapacity = try call(PVEMRequest(.capacity, site: device.site), device)
        try row.checkTime(at: .now)
        try requireLab(row.maxcpu == 8 && row.maxmem == 32 << 30 && row.storage.map(\.storage) == ["lab"])
    }

    func refused(_ device: PVEMDevice) throws {
        do {
            if device.site.grant == "read" { try verifyReader(device) }
            else { try verifySession(device) }
        } catch PVEMIssue.transport { return }
        throw Refusal.invariant
    }
}

@main @MainActor private struct DirectRehearsal {
    static var stage = "inputs"

    static func write(_ line: String) throws {
        try FileHandle.standardOutput.write(contentsOf: Data((line + "\n").utf8))
    }

    static func rehearse(_ channel: PVEMPairChannel) async throws {
        let lab = try await Fixture()
        stage = "connect"
        let line = try await channel.connect(host: lab.endpoint.host, port: lab.endpoint.port, code: lab.code)
        stage = "scope"
        let bundle = try PVEMEnrollmentBundle(line, binding: lab.binding, environment: "staging")
        try lab.review(bundle.reader)
        try lab.review(bundle.session)
        stage = "separation"
        do { _ = try PVEMRequest(session: .list, site: bundle.reader); throw Refusal.invariant }
        catch PVEMIssue.changed {}
        do { _ = try PVEMRequest(.inventory, site: bundle.session); throw Refusal.invariant }
        catch PVEMIssue.changed {}
        do { _ = try PVEMEnrollmentBundle(line, binding: lab.binding, environment: "wrong"); throw Refusal.invariant }
        catch PVEMIssue.invite {}

        let store = DisposableStore(bundle)
        stage = "sign"
        let pin = try bundle.reader.hostKey.fingerprint
        let pending = try await bundle.prepare(pin: pin, using: store)
        let resumed = try await bundle.resume(using: store)
        try requireLab(pending.response == resumed.response && pending.fingerprint == resumed.fingerprint)
        stage = "unapproved"
        try await store.refused(pending.reader)
        try await store.refused(pending.session)

        // The operator side receives only a comparison value. submit blocks on
        // the same pinned TLS connection while the coordinator compares it.
        stage = "submit"
        try write(pending.fingerprint)
        try await channel.submit(response: pending.response)
        await channel.cancel()
        try write("channel-closed")
        // The synthetic adapter writes its VM policy after the worker closes TLS.
        try requireLab(readLine() == "fixture-ready")
        stage = "dual-read"
        try await resumed.verify(using: store)
        stage = "capacity"
        try await store.capacity(resumed.reader)
        try write("verified")

        let firstIsRead = lab.binding.profile.kind == .lan
        let first = firstIsRead ? resumed.reader : resumed.session
        let second = firstIsRead ? resumed.session : resumed.reader
        stage = "first-revoke"
        try write("revoke-" + first.site.grant)
        try requireLab(readLine() == "revoked")
        try await store.refused(first)
        if firstIsRead { try await store.verifySession(second) }
        else { try await store.verifyReader(second) }
        stage = "last-revoke"
        try write("revoke-" + second.site.grant)
        try requireLab(readLine() == "revoked")
        try await store.refused(first)
        try await store.refused(second)
        try await store.forget(first)
        try await store.forget(second)
        try write("done")
    }

    static func main() async {
        if CommandLine.arguments.dropFirst() == ["--check"] {
            for kind in [SavedNetwork.Kind.lan, .mesh] {
                guard let endpoint = try? await Fixture.select(kind, port: 49152),
                      endpoint.host == Fixture.host, endpoint.port == 49152 else {
                    print("Decoder refused the synthetic " + kind.rawValue + " route")
                    exit(1)
                }
            }
            return
        }
        let channel = PVEMPairChannel()
        do { try await rehearse(channel) }
        catch {
            await channel.cancel()
            try? write("failed-" + stage)
            exit(1)
        }
    }
}
