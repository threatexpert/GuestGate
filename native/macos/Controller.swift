import Foundation
import Security
import Darwin

// Private stdio protocol. The parent owns stdin for the lifetime of a session.
@main enum Controller {
    struct Configuration: Decodable { let VM, Proxy, DNS: String; let Shared, FakeIP, EnableIPv6: Bool?; let PortMappings, RouteRules: String?; let AppProxy: AppProxyConfig? }
    static func emit(_ value: Any) throws {
        var data = try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed])
        data.append(10)
        try FileHandle.standardOutput.write(contentsOf: data)
    }

    static func profile(_ vm: String, save: Bool) throws {
        guard vm.hasPrefix("/"), vm.lowercased().hasSuffix(".vmx") else { throw Failure("虚拟机路径无效") }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "cn.threatexpert.GuestGate.profile",
            kSecAttrAccount as String: Fusion.identity(for: vm)
        ]
        var status: OSStatus
        if save {
            let data = FileHandle.standardInput.readDataToEndOfFile()
            guard data.count <= 64 * 1024, (try JSONSerialization.jsonObject(with:data)) is [String:Any] else {
                throw Failure("虚拟机配置无效")
            }
            let update = [kSecValueData as String: data]
            status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
            if status == errSecItemNotFound {
                status = SecItemAdd(query.merging(update) { _, new in new } as CFDictionary, nil)
            }
        } else {
            var result: CFTypeRef?
            let read = query.merging([kSecReturnData as String: true]) { _, new in new }
            status = SecItemCopyMatching(read as CFDictionary, &result)
            if status == errSecItemNotFound { try emit(NSNull()); return }
            if status == errSecSuccess, let data = result as? Data {
                try FileHandle.standardOutput.write(contentsOf:data)
            }
        }
        guard status == errSecSuccess else { throw Failure("无法读写 GuestGate 钥匙串配置（\(status)）") }
    }

    static func main() {
        signal(SIGPIPE, SIG_IGN)
        do {
            let args = CommandLine.arguments
            switch args.dropFirst().first {
            case "list": try emit(Fusion().machines())
            case "load", "save":
                guard args.count == 3 else { throw Failure("缺少虚拟机路径") }
                try profile(args[2], save: args[1] == "save")
            case "session":
                let input = IPCReader(.standardInput)
                guard let line = try input.header(limit: 96 * 1024) else { return }
                let cfg = try JSONDecoder().decode(Configuration.self, from:line)
                let session = FusionSession(vm:cfg.VM,proxy:cfg.Proxy,dns:cfg.DNS,shared:cfg.Shared ?? false,fakeIP:cfg.FakeIP ?? false,enableIPv6:cfg.EnableIPv6 ?? false,portMappings:cfg.PortMappings ?? "",routeRules:cfg.RouteRules ?? "",appProxy:cfg.AppProxy) { stage, detail, network in
                    try? emit(["Stage":stage,"Detail":detail,"Network":network])
                }
                DispatchQueue.global().async {
                    do {
                        while let header = try input.header(limit: 48 * 1024 + 8) {
                            try session.command(input.frame(header: header))
                        }
                    } catch {}
                    session.stop()
                }
                do { try session.run() }
                catch { if !session.cancelled { throw error } }
            default: throw Failure("无法识别的 Fusion 操作")
            }
        } catch {
            FileHandle.standardError.write(Data(error.localizedDescription.utf8))
            exit(1)
        }
    }
}
