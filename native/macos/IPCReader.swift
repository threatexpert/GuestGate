import Foundation
import Darwin

// A control header ends with LF. An optional @count prefix announces the raw
// body immediately after that LF. Keep any bytes read ahead for the next frame.
final class IPCReader {
    private let input: FileHandle
    private var buffered = Data()
    private var scratch = [UInt8](repeating: 0, count: 64 * 1024)

    init(_ input: FileHandle) { self.input = input }

    func header(limit: Int) throws -> Data? {
        var line = Data()
        while true {
            let newline = buffered.firstIndex(of: 10)
            let end = newline ?? buffered.endIndex
            let part = buffered[..<end]
            guard line.count + part.count <= limit else { throw Failure("会话控制消息过长") }
            line.append(contentsOf: part)
            if let newline {
                buffered.removeSubrange(...newline)
                return line
            }
            buffered.removeAll(keepingCapacity: true)
            // A single read(2) returns immediately when a short header arrives.
            // Waiting to fill the buffer here would deadlock request/response.
            let count = scratch.withUnsafeMutableBytes { bytes -> Int in
                var n: Int
                repeat {
                    n = Darwin.read(input.fileDescriptor, bytes.baseAddress, bytes.count)
                } while n < 0 && errno == EINTR
                return n
            }
            guard count >= 0 else { throw Failure("会话控制通道读取失败") }
            guard count > 0 else {
                if line.isEmpty { return nil }
                throw Failure("会话控制消息不完整")
            }
            buffered.append(contentsOf: scratch.prefix(count))
        }
    }

    func frame(header: Data) throws -> Data {
        var frame = header
        frame.append(10)
        guard header.first == 64 else { return frame }
        guard let space = header.firstIndex(of: 32) else { throw Failure("文件数据长度无效") }
        let digits = header.dropFirst().prefix(upTo: space)
        guard (1...6).contains(digits.count), digits.first != 48, digits.allSatisfy({ (48...57).contains($0) }),
              let count = Int(String(decoding: digits, as: UTF8.self)), (1...(512 * 1024)).contains(count)
        else { throw Failure("文件数据长度无效") }
        frame.reserveCapacity(frame.count + count)
        let taken = min(count, buffered.count)
        frame.append(contentsOf: buffered.prefix(taken))
        buffered.removeFirst(taken)
        var remaining = count - taken
        while remaining > 0 {
            guard let data = try input.read(upToCount: remaining), !data.isEmpty else {
                throw Failure("文件数据不完整")
            }
            frame.append(data)
            remaining -= data.count
        }
        return frame
    }
}
