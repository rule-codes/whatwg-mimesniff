import Byte

extension WHATWG.MIMESniff.Pattern {
    typealias Row = (pattern: WHATWG.MIMESniff.Pattern, type: WHATWG.MIMESniff.MIMEType)

    // SOURCE: MIME Sniffing Standard, "image type pattern matching algorithm"
    static let images: [Row] = [
        (exact([Byte](bitPatterns: [0x00, 0x00, 0x01, 0x00])), .known("image", "x-icon")),
        (exact([Byte](bitPatterns: [0x00, 0x00, 0x02, 0x00])), .known("image", "x-icon")),
        (text("BM"), .known("image", "bmp")),
        (text("GIF87a"), .known("image", "gif")),
        (text("GIF89a"), .known("image", "gif")),
        (framed("RIFF", gap: 4, "WEBPVP"), .known("image", "webp")),
        (exact([Byte](bitPatterns: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])), .known("image", "png")),
        (exact([Byte](bitPatterns: [0xFF, 0xD8, 0xFF])), .known("image", "jpeg")),
    ]

    // SOURCE: MIME Sniffing Standard, "audio or video type pattern matching algorithm"
    static let audioAndVideo: [Row] = [
        (framed("FORM", gap: 4, "AIFF"), .known("audio", "aiff")),
        (text("ID3"), .known("audio", "mpeg")),
        (text("OggS\0"), .known("application", "ogg")),
        (exact([Byte](utf8: "MThd") + [Byte](bitPatterns: [0x00, 0x00, 0x00, 0x06])), .known("audio", "midi")),
        (framed("RIFF", gap: 4, "AVI "), .known("video", "avi")),
        (framed("RIFF", gap: 4, "WAVE"), .known("audio", "wave")),
    ]

    // SOURCE: MIME Sniffing Standard, "font type pattern matching algorithm"
    static let fonts: [Row] = [
        (framed("", gap: 34, "LP"), .known("application", "vnd.ms-fontobject")),
        (exact([Byte](bitPatterns: [0x00, 0x01, 0x00, 0x00])), .known("font", "ttf")),
        (text("OTTO"), .known("font", "otf")),
        (text("ttcf"), .known("font", "collection")),
        (text("wOFF"), .known("font", "woff")),
        (text("wOF2"), .known("font", "woff2")),
    ]

    // SOURCE: MIME Sniffing Standard, "archive type pattern matching algorithm"
    static let archives: [Row] = [
        (exact([Byte](bitPatterns: [0x1F, 0x8B, 0x08])), .known("application", "x-gzip")),
        (exact([Byte](bitPatterns: [0x50, 0x4B, 0x03, 0x04])), .known("application", "zip")),
        (
            exact([Byte](bitPatterns: [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00])),
            .known("application", "x-rar-compressed")
        ),
    ]

    // SOURCE: MIME Sniffing Standard, "rules for identifying an unknown MIME type", sniff-scriptable rows
    static let scriptable: [Row] =
        [
            "<!DOCTYPE HTML", "<HTML", "<HEAD", "<SCRIPT", "<IFRAME", "<H1", "<DIV", "<FONT", "<TABLE", "<A",
            "<STYLE", "<TITLE", "<B", "<BODY", "<BR", "<P", "<!--",
        ].map { (tag($0), .known("text", "html")) } + [
            (exact([Byte](utf8: "<?xml"), ignoring: whitespace), .known("text", "xml")),
            (text("%PDF-"), .known("application", "pdf")),
        ]

    // SOURCE: MIME Sniffing Standard, "rules for identifying an unknown MIME type", the other rows
    static let unknown: [Row] = [
        (text("%!PS-Adobe-"), .known("application", "postscript")),
        (
            masked(
                [Byte](bitPatterns: [0xFE, 0xFF, 0x00, 0x00]),
                by: [Byte](bitPatterns: [0xFF, 0xFF, 0x00, 0x00])
            ),
            .known("text", "plain")
        ),
        (
            masked(
                [Byte](bitPatterns: [0xFF, 0xFE, 0x00, 0x00]),
                by: [Byte](bitPatterns: [0xFF, 0xFF, 0x00, 0x00])
            ),
            .known("text", "plain")
        ),
        (
            masked(
                [Byte](bitPatterns: [0xEF, 0xBB, 0xBF, 0x00]),
                by: [Byte](bitPatterns: [0xFF, 0xFF, 0xFF, 0x00])
            ),
            .known("text", "plain")
        ),
    ]
}
