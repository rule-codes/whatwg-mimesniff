extension WHATWG.MIMESniff.Resource {
    public init(supplied: WHATWG.MIMESniff.MIMEType? = nil, sniffing: WHATWG.MIMESniff.Sniffing = .allowed) {
        self.init(supplied: supplied, sniffing: sniffing, hasApacheBug: false)
    }

    // SOURCE: MIME Sniffing Standard, "supplied MIME type detection algorithm", for HTTP
    public init(
        contentTypes: some Swift.BidirectionalCollection<Swift.String>,
        sniffing: WHATWG.MIMESniff.Sniffing = .allowed
    ) {
        guard let value = contentTypes.last else {
            self.init(sniffing: sniffing)
            return
        }
        // SOURCE: the standard compares bytes: canonically equal strings are not "exactly equal".
        let hasApacheBug = [
            "text/plain", "text/plain; charset=ISO-8859-1", "text/plain; charset=iso-8859-1",
            "text/plain; charset=UTF-8",
        ].contains { $0.utf8.elementsEqual(value.utf8) }
        let supplied: WHATWG.MIMESniff.MIMEType?
        do throws(WHATWG.MIMESniff.MIMEType.Error) {
            supplied = try WHATWG.MIMESniff.MIMEType(value)
        } catch {
            supplied = nil
        }
        self.init(supplied: supplied, sniffing: sniffing, hasApacheBug: hasApacheBug)
    }
}
