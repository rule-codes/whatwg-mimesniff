public import Byte

extension WHATWG.MIMESniff.MIMEType {
    // SOURCE: MIME Sniffing Standard, the type pattern matching algorithms
    public init?(matching family: WHATWG.MIMESniff.Pattern.Family, in input: some Swift.Collection<Byte>) {
        let match = WHATWG.MIMESniff.Pattern.match(family, in: Swift.Array(input))
        guard let match else { return nil }
        self = match
    }
}
