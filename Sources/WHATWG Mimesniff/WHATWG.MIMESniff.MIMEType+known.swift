import IETF_RFC_9110

extension WHATWG.MIMESniff.MIMEType {
    static func known(_ type: Swift.String, _ subtype: Swift.String) -> Self {
        Self(type: .init(unchecked: type), subtype: .init(unchecked: subtype))
    }
}
