import IETF_RFC_9110
import INCITS_4

extension WHATWG.MIMESniff.MIMEType {
    // SOURCE: MIME Sniffing Standard, "MIME type groups"
    public var isImage: Bool {
        type.description == "image"
    }

    public var isAudioOrVideo: Bool {
        type.description == "audio" || type.description == "video" || essence == "application/ogg"
    }

    public var isFont: Bool {
        if type.description == "font" { return true }
        return switch essence {
        case "application/font-cff", "application/font-otf", "application/font-sfnt", "application/font-ttf",
            "application/font-woff", "application/vnd.ms-fontobject", "application/vnd.ms-opentype":
            true

        default:
            false
        }
    }

    public var isZIPBased: Bool {
        subtype.description.hasSuffix("+zip") || essence == "application/zip"
    }

    public var isArchive: Bool {
        switch essence {
        case "application/x-rar-compressed", "application/zip", "application/x-gzip": true
        default: false
        }
    }

    public var isXML: Bool {
        subtype.description.hasSuffix("+xml") || essence == "text/xml" || essence == "application/xml"
    }

    public var isHTML: Bool {
        essence == "text/html"
    }

    public var isScriptable: Bool {
        isXML || isHTML || essence == "application/pdf"
    }

    public var isJavaScript: Bool {
        Self.isJavaScript(essence: essence)
    }

    public var isJSON: Bool {
        subtype.description.hasSuffix("+json") || essence == "application/json" || essence == "text/json"
    }

    // SOURCE: MIME Sniffing Standard, "JavaScript MIME type essence match"
    public static func isJavaScriptEssenceMatch(_ string: some Swift.StringProtocol) -> Bool {
        isJavaScript(essence: Swift.String(string).ascii.lowercased())
    }

    private static func isJavaScript(essence: Swift.String) -> Bool {
        switch essence {
        case "application/ecmascript", "application/javascript", "application/x-ecmascript",
            "application/x-javascript", "text/ecmascript", "text/javascript", "text/javascript1.0",
            "text/javascript1.1", "text/javascript1.2", "text/javascript1.3", "text/javascript1.4",
            "text/javascript1.5", "text/jscript", "text/livescript", "text/x-ecmascript", "text/x-javascript":
            true

        default:
            false
        }
    }
}
