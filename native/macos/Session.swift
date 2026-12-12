import Foundation
import Darwin

struct AppProxyConfig: Decodable {
    let Enabled: Bool
    let Address: String
    let AutoCertificate: Bool?
}

final class FusionSession {
    private let appProxy: AppProxyConfig?
    private let lock = NSLock()
    private var stopping = false
    private var child: Process?
    private var control: FileHandle?
    private let vm, proxy, dns, portMappings, routeRules: String
    private let shared, fakeIP, enableIPv6: Bool
    let report: (Int, String, String) -> Void
    init(vm:String,proxy:String,dns:String,shared:Bool,fakeIP:Bool,enableIPv6:Bool,portMappings:String,routeRules:String,appProxy:AppProxyConfig?,report:@escaping(Int,String,String)->Void) {
        self.appProxy=appProxy
        self.fakeIP=fakeIP
        self.enableIPv6=enableIPv6
        self.portMappings=portMappings
        self.routeRules=routeRules
        self.shared=shared;self.vm=vm;self.proxy=proxy;self.dns=dns;self.report=report
    }
    func command(_ frame: Data) throws {
        lock.lock()
        let pipe = control
        lock.unlock()
        guard let pipe else { throw Failure("会话控制通道不可用") }
        try pipe.write(contentsOf: frame)
    }
    func stop() {
        lock.lock()
        stopping = true
        let process = child
        if let channel = control { _ = shutdown(channel.fileDescriptor, SHUT_RDWR) }
        lock.unlock()
        if let process, process.isRunning { process.terminate() }
    }
    var cancelled: Bool {lock.lock();defer{lock.unlock()};return stopping}
    private func check() throws { if cancelled {throw Failure("会话已停止")} }

    private func linkHeader(_ fd:Int32) throws -> [String] {
        var data=Data(),byte:UInt8=0
        let deadline=Date().addingTimeInterval(12)
        while Date()<deadline && data.count<512 {
            try check()
            var p=pollfd(fd:fd,events:Int16(POLLIN),revents:0)
            if poll(&p,1,200)<=0 {continue}
            guard read(fd,&byte,1)==1 else {break}
            if byte==10 {
                let text=String(decoding:data,as:UTF8.self)
                if text.hasPrefix("ERROR ") {throw Failure(String(text.dropFirst(6)))}
                return text.components(separatedBy:" ")
            }
            data.append(byte)
        }
        throw Failure("专用网线未能启动")
    }
    func run() throws {
        let fusion=try Fusion()
        report(0,"正在确认虚拟机和网卡","")
        var (nic,password)=try fusion.authenticate(vm)
        defer { if password != nil { let n=password!.count;password!.resetBytes(in:0..<n) } }
        try check()
        let identity=Fusion.identity(for:vm)
        let bin=URL(fileURLWithPath:CommandLine.arguments[0]).deletingLastPathComponent()
        var template=Array("/private/tmp/guestgate.XXXXXX".utf8CString)
        guard mkdtemp(&template) != nil else {throw Failure("无法建立会话目录")}
        let directory=String(cString:template), path=directory+"/link.sock"
        defer {unlink(path);rmdir(directory)}
        let server=gg_listen(path)
        guard server>=0 else {throw Failure("无法建立本地控制通道")}
        defer {Darwin.close(server)}
        let admin=Process()
        admin.executableURL=URL(fileURLWithPath:"/usr/bin/osascript")
        let script="""
        on run argv
          with timeout of 31536000 seconds
            set commandLine to ""
            repeat with arg in argv
              set commandLine to commandLine & " " & quoted form of (arg as text)
            end repeat
            do shell script commandLine with administrator privileges
          end timeout
        end run
        """
        admin.arguments=["-e",script,bin.appendingPathComponent(shared ? "guestgate-shared" : "guestgate-link").path,identity,path] + (shared ? [nic.mac,dns] : []) + (enableIPv6 ? ["ipv6"] : [])
        admin.standardOutput=FileHandle.nullDevice;admin.standardError=FileHandle.nullDevice
        admin.standardInput=FileHandle.nullDevice
        report(1,shared ? "等待 macOS 授权配置 VMnet1 的 DHCP 和网关" : "等待 macOS 授权创建专用网线","")
        var childWasConnected=false
        try admin.run()
        defer {
            if shared && childWasConnected {
                admin.waitUntilExit()
                if cancelled && admin.terminationStatus != 0 {
                    try? Controller.emit(["CleanupError":"VMnet1 清理未完成，请核对 Fusion 的 DHCP 配置和服务状态"])
                }
            } else if admin.isRunning { admin.terminate() }
        }
        var fd:Int32 = -1
        let deadline=Date().addingTimeInterval(120)
        while fd<0 && Date()<deadline && admin.isRunning {try check();fd=gg_accept(server)}
        guard fd>=0 else {throw Failure("未能获得专用网线的管理员授权")}
        childWasConnected=true
        let wire=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        defer {try? wire.close()}
        let header=try linkHeader(fd)
        guard header.count==(shared ? 5 : 3),header[0]=="LINK", (shared ? header[1]=="vmnet1" : header[1].range(of:"^feth[12][0-9]{4}$",options:.regularExpression) != nil) else {throw Failure("专用接口身份验证失败")}
        let iface=header[1]
        report(2,shared ? "VMnet1 已准备好，正在启动本地转发网关" : "专用网线已创建，正在启动本地转发网关",iface)
        try check()
        let engine = Process()
        var pair = [Int32](repeating: -1, count: 2)
        guard gg_control_pair(&pair) == 0 else { throw Failure("无法建立本地控制通道") }
        let channel = FileHandle(fileDescriptor: pair[0], closeOnDealloc: true)
        let engineChannel = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        defer { try? channel.close(); try? engineChannel.close() }
        engine.executableURL=bin.appendingPathComponent("guestgate-engine")
        // Commands, replies and progress share one private duplex socket.
        // Library stderr cannot inject log bytes into the file stream.
        engine.standardOutput=wire;engine.standardInput=engineChannel;engine.standardError=FileHandle.nullDevice
        try engine.run()
        defer {
            lock.lock();child=nil;control=nil;lock.unlock()
            _ = shutdown(channel.fileDescriptor, SHUT_RDWR)
            if engine.isRunning {engine.terminate()}
            engine.waitUntilExit()
        }
        try engineChannel.close()
        try wire.close()
        var cfg: [String:Any]=["RouteRules":routeRules,"PortMappings":portMappings,"FakeIP":fakeIP,"EnableIPv6":enableIPv6,"VM":vm,"GuestMAC":nic.mac,"LinkMAC":header[2],"Proxy":proxy,"DNS":dns]
        if let appProxy {
            cfg["AppProxy"] = ["Enabled":appProxy.Enabled,"Address":appProxy.Address,"AutoCertificate":appProxy.AutoCertificate ?? false] as [String:Any]
        }
        if shared {cfg["SharedPrefix"]=header[3];cfg["SharedRouter"]=header[4]}
        var json=try JSONSerialization.data(withJSONObject:cfg);json.append(10)
        try channel.write(contentsOf: json)
        lock.lock();child=engine;control=channel;lock.unlock()
        try check()
        let reader = IPCReader(channel)
        var attached = false
        while !cancelled, let header = try reader.header(limit: 512 * 1024 + 13) {
            if header.starts(with: "LIVE ".utf8) {
                let frame = try reader.frame(header: Data(header.dropFirst(5)))
                try FileHandle.standardOutput.write(contentsOf: frame)
                continue
            }
            let line = String(decoding: header, as: UTF8.self)
            if line.hasPrefix("ERROR ") {throw Failure(String(line.dropFirst(6)))}
            if line.hasPrefix("READY "), !attached {
                let fields=line.split(separator:" ")
                guard fields.count==4 else {throw Failure("网关状态无效")}
                try check();report(3,"本地网关已就绪，虚拟机将使用 \(fields[1]) 作为默认网关",iface)
                try fusion.attach(vm,nic,password,iface)
                attached=true
                report(4,"等待虚拟机接入 · 网关 \(fields[1]) · DNS \(fields[3])",iface)
            } else if attached && line.hasPrefix("LEASE ") {
                report(4,"已通过 DHCP 为虚拟机分配 IP 地址 \(line.dropFirst(6))",iface)
            } else if attached && line=="ONLINE" {
                report(5,"已收到虚拟机流量",iface)
            }
        }
        if !cancelled {throw Failure("虚拟网卡或代理引擎已退出，网络通道已关闭")}
    }
}
