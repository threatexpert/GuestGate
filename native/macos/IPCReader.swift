import Foundation
import Darwin

// A control header ends with LF. An optional @count prefix announces the raw
// body immediately after that LF. Keep any bytes read ahead for the next frame.
final class IPCReader {
    private let input: FileHandle
    private var scratch = [UInt8](repeating: 0, count: 64 * 1024)
    private var start = 0
    private var end = 0

    init(_ input: FileHandle) { self.input = input }

    private func refill(limit: Int) throws -> Bool {
        // A single read(2) returns when a short header arrives. Waiting to
        // fill the buffer here would deadlock a request waiting for a reply.
        let count = scratch.withUnsafeMutableBytes { bytes -> Int in
            var n: Int
            repeat {
                n = Darwin.read(input.fileDescriptor, bytes.baseAddress, min(limit, bytes.count))
            } while n < 0 && errno == EINTR
            return n
        }
        guard count >= 0 else { throw Failure("会话控制通道读取失败") }
        start = 0
        end = count
        return count > 0
    }

    func header(limit: Int) throws -> Data? {
        var line = Data()
        while true {
            if start == end, try !refill(limit: scratch.count) {
                if line.isEmpty { return nil }
                throw Failure("会话控制消息不完整")
            }
            let newline = scratch[start..<end].firstIndex(of: 10)
            let part = scratch[start..<(newline ?? end)]
            guard line.count + part.count <= limit else { throw Failure("会话控制消息过长") }
            line.append(contentsOf: part)
            if let newline {
                start = newline + 1
                return line
            }
            start = end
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
        var remaining = count
        while remaining > 0 {
            if start == end, try !refill(limit: remaining) {
                throw Failure("文件数据不完整")
            }
            let taken = min(remaining, end - start)
            frame.append(contentsOf: scratch[start..<(start + taken)])
            start += taken
            remaining -= taken
        }
        return frame
    }
}
