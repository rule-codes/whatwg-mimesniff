import Byte

extension WHATWG.MIMESniff.Pattern {
    // SOURCE: MIME Sniffing Standard, "whitespace byte"
    static let whitespace = Swift.Set([Byte](bitPatterns: [0x09, 0x0A, 0x0C, 0x0D, 0x20]))

    static func exact(_ bytes: [Byte], ignoring ignored: Swift.Set<Byte> = []) -> Self {
        let mask = [Byte](repeating: Byte(bitPattern: 0xFF), count: bytes.count)
        return Self(bytes: bytes, mask: mask, ignored: ignored, isTagTerminated: false)
    }

    static func text(_ text: Swift.String) -> Self {
        exact([Byte](utf8: text))
    }

    static func masked(_ bytes: [Byte], by mask: [Byte]) -> Self {
        Self(bytes: bytes, mask: mask, ignored: [], isTagTerminated: false)
    }

    static func framed(_ lead: Swift.String, gap: Swift.Int, _ tail: Swift.String) -> Self {
        let head = [Byte](utf8: lead)
        let end = [Byte](utf8: tail)
        let zeros = [Byte](repeating: Byte(bitPattern: 0x00), count: gap)
        let ones = Byte(bitPattern: 0xFF)
        return masked(
            head + zeros + end,
            by: [Byte](repeating: ones, count: head.count) + zeros + [Byte](repeating: ones, count: end.count)
        )
    }

    // SOURCE: MIME Sniffing Standard, the scriptable rows: letters match in either ASCII case
    static func tag(_ text: Swift.String) -> Self {
        let bytes = [Byte](utf8: text)
        let mask = bytes.map { Byte(bitPattern: (0x41...0x5A).contains($0.bitPattern) ? 0xDF : 0xFF) }
        return Self(bytes: bytes, mask: mask, ignored: whitespace, isTagTerminated: true)
    }
}
