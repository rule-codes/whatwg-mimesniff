import Byte

extension WHATWG.MIMESniff.Resource {
    // SOURCE: MIME Sniffing Standard, "rules for identifying an unknown MIME type"
    static func identified(_ header: [Byte], isSniffingScriptable: Bool) -> WHATWG.MIMESniff.MIMEType {
        typealias Pattern = WHATWG.MIMESniff.Pattern
        if isSniffingScriptable, let type = Pattern.first(of: Pattern.scriptable, matching: header) { return type }
        let match =
            Pattern.first(of: Pattern.unknown, matching: header)
            ?? Pattern.match(.image, in: header)
            ?? Pattern.match(.audioOrVideo, in: header)
            ?? Pattern.match(.archive, in: header)
        return match ?? plainOrOctets(header)
    }

    // SOURCE: MIME Sniffing Standard, "rules for distinguishing if a resource is text or binary"
    static func textOrBinary(_ header: [Byte]) -> WHATWG.MIMESniff.MIMEType {
        let marks = [
            [Byte](bitPatterns: [0xFE, 0xFF]),
            [Byte](bitPatterns: [0xFF, 0xFE]),
            [Byte](bitPatterns: [0xEF, 0xBB, 0xBF]),
        ]
        return marks.contains { header.starts(with: $0) } ? .known("text", "plain") : plainOrOctets(header)
    }

    // SOURCE: MIME Sniffing Standard, "binary data byte"
    private static func plainOrOctets(_ header: [Byte]) -> WHATWG.MIMESniff.MIMEType {
        let isBinary = header.contains { byte in
            switch byte.bitPattern {
            case 0x00...0x08, 0x0B, 0x0E...0x1A, 0x1C...0x1F: true
            default: false
            }
        }
        return isBinary ? .known("application", "octet-stream") : .known("text", "plain")
    }
}
