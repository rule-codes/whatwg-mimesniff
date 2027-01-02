extension WHATWG.MIMESniff.MIMEType {
    // SOURCE: MIME Sniffing Standard, "minimize a supported MIME type"
    public func minimized(isSupported: (Self) -> Bool) -> Swift.String {
        if isJavaScript {
            "text/javascript"
        } else if isJSON {
            "application/json"
        } else if essence == "image/svg+xml" {
            "image/svg+xml"
        } else if isXML {
            "application/xml"
        } else if isSupported(self) {
            essence
        } else {
            ""
        }
    }
}
