import AppKit
import CryptoKit
import Foundation
import Security

struct Failure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct Fusion {
    let directory: URL
    init() throws {
        guard let bundle = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.vmware.fusion") else {
            throw Failure("未找到 VMware Fusion")
        }
        directory = bundle.appendingPathComponent("Contents/Library")
    }

    func tool(_ name: String, _ arguments: [String], password: Data? = nil) throws -> (Int32, Data) {
        let job = Process(), output = Pipe(), input = Pipe()
        job.executableURL = directory.appendingPathComponent(name)
        job.arguments = arguments
        job.standardInput = input
        job.standardOutput = output
        job.standardError = output
        try job.run()
        let expiry = DispatchWorkItem { if job.isRunning { job.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now()+18, execute: expiry)
        defer { expiry.cancel() }
        if let password {
            try? input.fileHandleForWriting.write(contentsOf: password)
            try? input.fileHandleForWriting.write(contentsOf: Data([10]))
        }
        input.fileHandleForWriting.closeFile()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        job.waitUntilExit()
        return (job.terminationStatus, data)
    }

    func machines() throws -> [String] {
        let (status, data) = try tool("vmrun", ["-T","fusion","list"])
        guard status == 0 else { throw Failure("Fusion 未能列出运行中的虚拟机") }
        return String(decoding:data,as:UTF8.self).components(separatedBy:.newlines)
            .filter { $0.hasPrefix("/") && $0.lowercased().hasSuffix(".vmx") }
    }

    struct NIC: Decodable {
        let label, connectionType, connectionStatus: String
        let generatedAddress, address, addressType, vnet, bsdName: String?
        let startConnected: Bool?
        var mac: String { addressType?.lowercased()=="static" ? (address ?? "") : (generatedAddress ?? address ?? "") }
    }

    func readNIC(_ vm: String, _ password: Data?) throws -> NIC? {
        struct Devices: Decodable { let devices: [NIC] }
        let (rc, data) = try tool("vmcli",[vm,"Ethernet","query","-f","json"],password:password)
        if rc != 0 { return nil }
        let nics = try JSONDecoder().decode(Devices.self,from:data).devices
        guard nics.count == 1, let n = nics.first,
              n.label.range(of:"^ethernet[0-9]+$",options:.regularExpression) != nil,
              n.mac.range(of:"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$",options:.regularExpression) != nil
        else { throw Failure("严格隔离要求虚拟机只配置一个有明确 MAC 地址的网络适配器") }
        return n
    }

    func authenticate(_ vm: String) throws -> (NIC, Data?) {
        guard try machines().contains(vm) else { throw Failure("虚拟机已停止运行") }
        if let nic = try readNIC(vm,nil) { return (nic,nil) }
        let query: [String:Any] = [
            kSecClass as String:kSecClassGenericPassword, kSecAttrService as String:vm,
            kSecAttrAccount as String:NSUserName(), kSecAttrLabel as String:"VMware Fusion encryption",
            kSecAttrDescription as String:"Virtual Machine password",
            kSecMatchLimit as String:kSecMatchLimitOne, kSecReturnData as String:true
        ]
        var value: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary,&value)
        guard status == errSecSuccess, let password = value as? Data, !password.isEmpty else {
            if status == errSecUserCanceled || status == errSecAuthFailed { throw Failure("未获得这台虚拟机的钥匙串授权") }
            throw Failure("无法读取网卡。加密虚拟机需要先在 Fusion 中为这台机器记住密码。")
        }
        guard let nic = try readNIC(vm,password) else { throw Failure("Fusion 未接受这台虚拟机的已保存凭据") }
        return (nic,password)
    }

    static func identity(for vm: String) -> String {
        let path=URL(fileURLWithPath:vm).resolvingSymlinksInPath().standardizedFileURL.path
        return SHA256.hash(data:Data(path.utf8)).map{String(format:"%02x",$0)}.joined()
    }

    static func bound(_ nic:NIC,to device:String) -> Bool {
        device == "vmnet1" ? nic.connectionType.lowercased()=="hostonly" :
            nic.connectionType=="custom" && nic.vnet==device && nic.bsdName==device
    }

    func attach(_ vm: String, _ original: NIC, _ password: Data?, _ device: String) throws {
        guard let n = try readNIC(vm,password), n.mac == original.mac, n.label == original.label else {
            throw Failure("网卡在准备期间发生变化")
        }
        func command(_ name:String, _ args:[String], _ failure:String) throws {
            guard try tool(name,args,password:password).0 == 0 else { throw Failure(failure) }
        }
        // A failed partial edit must not reconnect the previous backing on boot.
        try command("vmcli",[vm,"Ethernet","SetStartConnected",n.label,"false"],"无法保护网卡的开机连接状态")
        if n.connectionStatus == "connected" {
            try command("vmrun",["-T","fusion","disconnectNamedDevice",vm,n.label],"无法断开原网络")
            Thread.sleep(forTimeInterval:1.5)
        }
        let shared = device == "vmnet1"
        let mode = shared ? "hostonly" : "custom"
        try command("vmcli",[vm,"Ethernet","SetConnectionType",n.label,mode],"无法选择虚拟网络")
        if !shared {
            try command("vmcli",[vm,"Ethernet","SetCustomTypeBacking",n.label,device,device,"GuestGate private Ethernet"],"无法绑定专用网线")
        }
        guard let bound = try readNIC(vm,password), Fusion.bound(bound,to:device), bound.mac == n.mac else {
            throw Failure("Fusion 未确认目标网络，网卡已保持断开")
        }
        if n.startConnected == true {
            try command("vmcli",[vm,"Ethernet","SetStartConnected",n.label,"true"],"无法恢复网卡的开机连接设置")
        }
        try command("vmrun",["-T","fusion","connectNamedDevice",vm,n.label],"无法接通专用网线")
        guard let live = try readNIC(vm,password), live.connectionStatus == "connected", Fusion.bound(live,to:device) else {
            throw Failure("Fusion 未确认网卡已接通专用网络")
        }
    }
}
