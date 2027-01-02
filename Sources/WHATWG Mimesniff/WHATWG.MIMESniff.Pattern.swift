public import Byte

extension WHATWG.MIMESniff {
    // SOURCE: MIME Sniffing Standard, "byte pattern" and "pattern mask"
    public struct Pattern: Hashable, Sendable {
        public let bytes: [Byte]

        public let mask: [Byte]

        public let ignored: Swift.Set<Byte>

        let isTagTerminated: Bool
    }
}
