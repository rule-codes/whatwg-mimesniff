import Byte

extension WHATWG.MIMESniff.Pattern {
    // SOURCE: MIME Sniffing Standard, "matches the signature for WebM"
    static func isWebM(_ sequence: [Byte]) -> Bool {
        let length = sequence.count
        guard sequence.starts(with: [Byte](bitPatterns: [0x1A, 0x45, 0xDF, 0xA3])) else { return false }
        let marker = [Byte](bitPatterns: [0x42, 0x82])
        let name = [Byte](utf8: "webm")
        var iter = 4
        while iter < length, iter < 38 {
            if sequence[iter...].starts(with: marker) {
                iter += 2
                if iter >= length { break }
                // SOURCE: MIME Sniffing Standard, "parse a vint": the width is one more than the leading zeros.
                iter += Swift.min(sequence[iter].bitPattern.leadingZeroBitCount + 1, 8)
                if iter >= length - 4 { break }
                // SOURCE: MIME Sniffing Standard, "matching a padded sequence"
                if sequence[iter...].drop(while: { $0.bitPattern == 0x00 }).starts(with: name) { return true }
            }
            iter += 1
        }
        return false
    }
}
