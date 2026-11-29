import Foundation
import Darwin

final class FusionSession {
    private let lock = NSLock()
    private var stopping = false
    private var networkError: String?
    private var child: Process?
    private var control: FileHandle?
    private let vm, proxy, dns: String
    private let shared: Bool
    let report: (Int, String, String) -> Void
    init(vm:String,proxy:String,dns:String,shared:Bool,report:@escaping(Int,String,String)->Void) {
        self.shared=shared;self.vm=vm;self.proxy=proxy;self.dns=dns;self.report=report
    }
    func command(_ line: String) throws {
        lock.lock()
        let pipe = control
        lock.unlock()
        guard let pipe, line.utf8.count <= 65536 else { throw Failure("会话控制通道不可用") }
        try pipe.write(contentsOf: Data((line+"\n").utf8))
    }
    func stop() {
        lock.lock();stopping=true;let process=child;lock.unlock()
        if let process, process.isRunning { process.terminate() }
    }
    private func networkChanged(_ message:String) {
        lock.lock()
        guard !stopping, networkError == nil else {lock.unlock();return}
        networkError=message
        let engine=child
        lock.unlock()
        if let engine,engine.isRunning {engine.terminate()}
    }
    private var networkFailure:String? {lock.lock();defer{lock.unlock()};return networkError}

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
        admin.arguments=["-e",script,bin.appendingPathComponent(shared ? "guestgate-shared" : "guestgate-link").path,identity,path] + (shared ? [nic.mac,dns] : [])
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
        let engine=Process(), config=Pipe(), log=Pipe()
        engine.executableURL=bin.appendingPathComponent("guestgate-engine")
        engine.standardOutput=wire;engine.standardInput=config;engine.standardError=log
        try engine.run()
        try wire.close()
        lock.lock();child=engine;control=config.fileHandleForWriting;lock.unlock()
        defer {
            config.fileHandleForWriting.closeFile()
            if engine.isRunning {engine.terminate()}
            engine.waitUntilExit()
            lock.lock();child=nil;control=nil;lock.unlock()
        }
        try check()
        var cfg=["VM":vm,"GuestMAC":nic.mac,"LinkMAC":header[2],"Proxy":proxy,"DNS":dns.isEmpty ? "8.8.8.8" : dns]
        if shared {cfg["SharedPrefix"]=header[3];cfg["SharedRouter"]=header[4]}
        var json=try JSONSerialization.data(withJSONObject:cfg);json.append(10)
        try config.fileHandleForWriting.write(contentsOf:json)
        let reader=log.fileHandleForReading
        var pending=Data(),attached=false
        var monitor:DispatchSourceTimer?
        defer {monitor?.cancel()}
        let credential=password
        let originalMAC=nic.mac
        while !cancelled {
            let data=reader.availableData
            if data.isEmpty {break}
            pending.append(data)
            while let pos=pending.firstIndex(of:10) {
                let line=String(decoding:pending[..<pos],as:UTF8.self)
                pending.removeSubrange(...pos)
                if line.hasPrefix("LIVE ") {
                    try FileHandle.standardOutput.write(contentsOf:Data((line.dropFirst(5)+"\n").utf8))
                    continue
                }
                if line.hasPrefix("ERROR ") {throw Failure(String(line.dropFirst(6)))}
                if line.hasPrefix("READY "), !attached {
                    let fields=line.split(separator:" ")
                    guard fields.count==4 else {throw Failure("网关状态无效")}
                    try check();report(3,"本地网关已就绪，虚拟机将使用 \(fields[1]) 作为默认网关",iface)
                    try fusion.attach(vm,nic,password,iface)
                    attached=true
                    // Verify the live Fusion binding if the operator edits the NIC outside GuestGate.
                    let timer=DispatchSource.makeTimerSource(queue:DispatchQueue(label:"GuestGate.Fusion.binding"))
                    timer.schedule(deadline:.now()+3,repeating:3)
                    timer.setEventHandler { [weak self] in
                        guard let self,!self.cancelled else {return}
                        do {
                            guard let current=try fusion.readNIC(self.vm,credential),
                                  current.mac==originalMAC, current.connectionStatus=="connected",
                                  Fusion.bound(current,to:iface) else {
                                self.networkChanged("Fusion 网卡已断开或切换到其他网络。代理已停止，请核对当前网卡，NAT 或桥接可能直接联网。")
                                return
                            }
                        } catch {self.networkChanged("无法复核 Fusion 网卡，代理会话已停止")}
                    }
                    monitor=timer;timer.resume()
                    report(4,"等待客户机接入 · 网关 \(fields[1]) · DNS \(fields[3])",iface)
                } else if attached && line.hasPrefix("LEASE ") {
                    report(4,"已下发 DHCP · 客户机 \(line.dropFirst(6))",iface)
                } else if attached && line=="ONLINE" {
                    report(5,"已收到客户机流量",iface)
                }
            }
            if pending.count>65536 {throw Failure("网关状态数据无效")}
        }
        if let why=networkFailure {throw Failure(why)}
        if !cancelled {throw Failure("虚拟网卡或代理引擎已退出，网络通道已关闭")}
    }
}
