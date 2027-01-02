extension WHATWG.MIMESniff {
    // SOURCE: MIME Sniffing Standard, "handling a resource": the metadata a user agent keeps
    public struct Resource: Hashable, Sendable {
        public let supplied: MIMEType?

        public let sniffing: Sniffing

        let hasApacheBug: Bool
    }
}
