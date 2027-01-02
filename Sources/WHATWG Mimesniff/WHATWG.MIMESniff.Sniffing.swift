extension WHATWG.MIMESniff {
    // SOURCE: MIME Sniffing Standard, "no-sniff flag"
    @frozen public enum Sniffing: Hashable, Sendable {
        case allowed
        case refused
    }
}
