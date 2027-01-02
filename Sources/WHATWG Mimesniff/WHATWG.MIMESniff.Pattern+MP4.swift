import Byte

extension WHATWG.MIMESniff.Pattern {
    // SOURCE: MIME Sniffing Standard, "matches the signature for MP4"
    static func isMP4(_ sequence: [Byte]) -> Bool {
        guard sequence.count >= 12 else { return false }
        let size = sequence.prefix(4).reduce(0) { $0 << 8 | Swift.Int($1.bitPattern) }
        guard sequence.count >= size, size % 4 == 0 else { return false }
        guard sequence[4..<8].elementsEqual([Byte](utf8: "ftyp")) else { return false }
        let brand = [Byte](utf8: "mp4")
        if sequence[8..<11].elementsEqual(brand) { return true }
        return stride(from: 16, to: size, by: 4).contains { sequence[$0..<($0 + 3)].elementsEqual(brand) }
    }
}
