public import IETF_RFC_9110
import INCITS_4

extension WHATWG.MIMESniff {
    // SOURCE: MIME Sniffing Standard, "MIME type representation"
    public struct MIMEType: Hashable, Sendable {
        public let type: IETF.RFC.`9110`.Token

        public let subtype: IETF.RFC.`9110`.Token

        public let parameters: [Parameter]

        public init(
            type: IETF.RFC.`9110`.Token,
            subtype: IETF.RFC.`9110`.Token,
            parameters: [Parameter] = []
        ) {
            self.type = Self.lowercased(type)
            self.subtype = Self.lowercased(subtype)
            var names: Swift.Set<IETF.RFC.`9110`.Token> = []
            self.parameters = parameters.filter { names.insert($0.name).inserted }
        }
    }
}

extension WHATWG.MIMESniff.MIMEType {
    public var essence: Swift.String {
        "\(type)/\(subtype)"
    }

    static func lowercased(_ token: IETF.RFC.`9110`.Token) -> IETF.RFC.`9110`.Token {
        IETF.RFC.`9110`.Token(unchecked: token.description.ascii.lowercased())
    }
}
