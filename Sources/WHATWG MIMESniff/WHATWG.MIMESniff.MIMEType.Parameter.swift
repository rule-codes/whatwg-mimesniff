public import IETF_RFC_9110

extension WHATWG.MIMESniff.MIMEType {
    public struct Parameter: Hashable, Sendable {
        public let name: IETF.RFC.`9110`.Token

        public let value: Swift.String

        public init(name: IETF.RFC.`9110`.Token, value: Swift.String) throws(Error) {
            // SOURCE: MIME Sniffing Standard, "HTTP quoted-string token code point". In UTF-8,
            // U+0080 through U+00FF are the lead bytes C2 and C3 with continuation bytes.
            let allowed = value.utf8.allSatisfy { $0 == 0x09 || (0x20...0x7E).contains($0) || (0x80...0xC3).contains($0) }
            guard allowed else { throw .invalidValue }
            self.name = WHATWG.MIMESniff.MIMEType.lowercased(name)
            self.value = value
        }
    }
}
