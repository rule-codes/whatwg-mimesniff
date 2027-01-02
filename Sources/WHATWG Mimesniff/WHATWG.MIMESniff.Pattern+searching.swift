import Byte

extension WHATWG.MIMESniff.Pattern {
    static func first(of rows: [Row], matching input: [Byte]) -> WHATWG.MIMESniff.MIMEType? {
        rows.first { $0.pattern.matches(input) }?.type
    }

    static func match(_ family: Family, in input: [Byte]) -> WHATWG.MIMESniff.MIMEType? {
        switch family {
        case .image: first(of: images, matching: input)
        case .audioOrVideo: first(of: audioAndVideo, matching: input) ?? signature(in: input)
        case .font: first(of: fonts, matching: input)
        case .archive: first(of: archives, matching: input)
        }
    }

    private static func signature(in input: [Byte]) -> WHATWG.MIMESniff.MIMEType? {
        if isMP4(input) {
            .known("video", "mp4")
        } else if isWebM(input) {
            .known("video", "webm")
        } else if isMP3(input) {
            .known("audio", "mpeg")
        } else {
            nil
        }
    }
}
