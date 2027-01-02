import Byte
import Testing
import WHATWG_Mimesniff

@Suite
struct `WHATWG.MIMESniff.Resource+computing Tests` {
    private static func computed(
        _ contentTypes: [Swift.String],
        _ resource: [Byte],
        sniffing: WHATWG.MIMESniff.Sniffing = .allowed
    ) -> Swift.String {
        WHATWG.MIMESniff.Resource(contentTypes: contentTypes, sniffing: sniffing)
            .computedType(of: resource) { _ in true }
            .description
    }

    private static let png = [Byte](bitPatterns: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])

    private static let zip = [Byte](bitPatterns: [0x50, 0x4B, 0x03, 0x04, 0x00, 0x00])

    // SOURCE: web-platform-tests, mimesniff/sniffing: html.window.js, html-comment.tentative.window.js
    @Test(arguments: [
        "<!DOCTYPE html><html>", "<!doctype HTML ", " \t\r\n<html>", "<head>", "<script>", "<iframe ", "<h1>",
        "<div>", "<font>", "<table>", "<a>", "<style>", "<title>", "<b>", "<body>", "<br>", "<p>", "<!-->",
        "<!--This is a comment not followed by a space -->",
    ])
    func `identifies HTML where it may be scripted`(input: Swift.String) {
        let expected = input.hasPrefix("<!--This") ? "text/plain" : "text/html"
        #expect(Self.computed([], [Byte](utf8: input)) == expected)
        #expect(Self.computed([], [Byte](utf8: input), sniffing: .refused) == "text/plain")
    }

    @Test(arguments: [
        ("<?xml version", "text/xml"), ("%PDF-1.7", "application/pdf"), ("%!PS-Adobe-3", "application/postscript"),
        ("<ahref", "text/plain"), ("plain", "text/plain"), ("", "text/plain"), ("GIF89a", "image/gif"),
        ("ID3", "audio/mpeg"), ("\u{0}", "application/octet-stream"),
    ])
    func `identifies a resource of no known type`(input: Swift.String, expected: Swift.String) {
        for supplied in [[], ["unknown/unknown"], ["application/unknown"], ["*/*"], ["bogus"]] {
            #expect(Self.computed(supplied, [Byte](utf8: input)) == expected)
        }
    }

    @Test
    func `keeps a supplied XML or HTML type`() {
        #expect(Self.computed(["text/html"], Self.png) == "text/html")
        #expect(Self.computed(["image/svg+xml"], Self.png) == "image/svg+xml")
    }

    // SOURCE: web-platform-tests, mimesniff/sniffing/mislabeled-binary-resource.tentative.window.js
    @Test
    func `tells text from binary under the Apache content types alone`() {
        for value in [
            "text/plain", "text/plain; charset=ISO-8859-1", "text/plain; charset=iso-8859-1",
            "text/plain; charset=UTF-8",
        ] {
            #expect(Self.computed([value], Self.zip) == "application/octet-stream")
            #expect(Self.computed([value], Self.png) == "application/octet-stream")
            #expect(Self.computed([value], [Byte](utf8: "<html>")) == "text/plain")
            #expect(Self.computed([value], [Byte](bitPatterns: [0xFE, 0xFF, 0x00])) == "text/plain")
            #expect(Self.computed([value], [Byte](bitPatterns: [0xFF, 0xFE, 0x00])) == "text/plain")
            #expect(Self.computed([value], [Byte](bitPatterns: [0xEF, 0xBB, 0xBF, 0x00])) == "text/plain")
        }
        #expect(Self.computed(["text/plain;charset=UTF-8"], Self.zip) == "text/plain;charset=UTF-8")
        #expect(Self.computed(["text/plain", "text/css"], Self.zip) == "text/css")
        #expect(Self.computed(["text/plain"], Self.zip, sniffing: .refused) == "text/plain")
    }

    @Test
    func `corrects an image or media type only where it is supported`() {
        #expect(Self.computed(["image/gif"], Self.png) == "image/png")
        #expect(Self.computed(["video/mp4"], [Byte](utf8: "ID3")) == "audio/mpeg")
        #expect(Self.computed(["image/gif"], [Byte](utf8: "none")) == "image/gif")
        #expect(Self.computed(["application/zip"], Self.png) == "application/zip")
        let resource = WHATWG.MIMESniff.Resource(contentTypes: ["image/gif"])
        #expect(resource.computedType(of: Self.png) { _ in false }.essence == "image/gif")
    }

    @Test
    func `reads no further than the resource header`() {
        let late = [Byte](repeating: Byte(bitPattern: 0x61), count: 1445) + [Byte(bitPattern: 0x00)]
        #expect(Self.computed([], late) == "text/plain")
        #expect(Self.computed([], [Byte](late.dropFirst())) == "application/octet-stream")
        #expect(WHATWG.MIMESniff.Resource.hasWholeHeader(late))
        #expect(!WHATWG.MIMESniff.Resource.hasWholeHeader(late.prefix(1444)))
    }

    @Test
    func `sniffs for the context that asks`() throws {
        let gif = WHATWG.MIMESniff.Resource(supplied: try .init("image/gif"))
        #expect(gif.computedType(of: Self.png, in: .image)?.essence == "image/png")
        #expect(gif.computedType(of: Self.png, in: .audioOrVideo)?.essence == "image/gif")
        #expect(gif.computedType(of: [Byte](utf8: "wOFF"), in: .font)?.essence == "font/woff")
        #expect(gif.computedType(of: Self.png, in: .plugin)?.essence == "image/gif")
        #expect(gif.computedType(of: Self.png, in: .style)?.essence == "image/gif")
        #expect(gif.computedType(of: Self.png, in: .script)?.essence == "image/gif")
        #expect(gif.computedType(of: Self.png, in: .textTrack)?.essence == "text/vtt")
        #expect(gif.computedType(of: Self.png, in: .cacheManifest)?.essence == "text/cache-manifest")
        let svg = WHATWG.MIMESniff.Resource(supplied: try .init("image/svg+xml"))
        #expect(svg.computedType(of: Self.png, in: .image)?.essence == "image/svg+xml")
        let unknown = WHATWG.MIMESniff.Resource()
        #expect(unknown.computedType(of: Self.png, in: .plugin)?.essence == "application/octet-stream")
        #expect(unknown.computedType(of: Self.png, in: .script) == nil)
    }
}
