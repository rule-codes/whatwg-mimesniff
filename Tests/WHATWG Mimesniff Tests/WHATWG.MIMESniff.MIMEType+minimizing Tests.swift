import Byte
import IETF_RFC_8259
import Testing
import WHATWG_Mimesniff

@Suite
struct `WHATWG.MIMESniff.MIMEType+minimizing Tests` {
    // SOURCE: web-platform-tests, mimesniff/mime-types/resources/mime-types-minimized.json
    private static let cases = #"""
        [
          {
            "input": "application/ecmascript",
            "output": "text/javascript"
          },
          {
            "input": "application/javascript",
            "output": "text/javascript"
          },
          {
            "input": "application/x-ecmascript",
            "output": "text/javascript"
          },
          {
            "input": "application/x-javascript",
            "output": "text/javascript"
          },
          {
            "input": "text/ecmascript",
            "output": "text/javascript"
          },
          {
            "input": "text/javascript",
            "output": "text/javascript"
          },
          {
            "input": "text/javascript1.0",
            "output": "text/javascript"
          },
          {
            "input": "text/javascript1.1",
            "output": "text/javascript"
          },
          {
            "input": "text/javascript1.2",
            "output": "text/javascript"
          },
          {
            "input": "text/javascript1.3",
            "output": "text/javascript"
          },
          {
            "input": "text/javascript1.4",
            "output": "text/javascript"
          },
          {
            "input": "text/javascript1.5",
            "output": "text/javascript"
          },
          {
            "input": "text/jscript",
            "output": "text/javascript"
          },
          {
            "input": "text/livescript",
            "output": "text/javascript"
          },
          {
            "input": "text/x-ecmascript",
            "output": "text/javascript"
          },
          {
            "input": "text/x-javascript",
            "output": "text/javascript"
          },
          {
            "input": "application/json",
            "output": "application/json"
          },
          {
            "input": "text/json",
            "output": "application/json"
          },
          {
            "input": "application/ld+json",
            "output": "application/json"
          },
          {
            "input": "image/svg+xml",
            "output": "image/svg+xml"
          },
          {
            "input": "application/xml",
            "output": "application/xml"
          },
          {
            "input": "text/xml",
            "output": "application/xml"
          },
          {
            "input": "application/rss+xml",
            "output": "application/xml"
          },
          {
            "input": "application/xhtml+xml",
            "output": "application/xml"
          },
          {
            "input": "application/atom+xml",
            "output": "application/xml"
          },
          {
            "input": "text/example+xml",
            "output": "application/xml"
          },
          {
            "input": "image/example+xml",
            "output": "application/xml"
          },
          {
            "input": "font/example+xml",
            "output": "application/xml"
          },
          {
            "input": "TEXT/EXAMPLE+XML",
            "output": "application/xml"
          },
          {
            "input": "text/example+xml; charset=utf-8",
            "output": "application/xml"
          },
          {
            "input": "image/png;7a752164-f10e-11ed-a05b-0242ac120003",
            "output": "image/png"
          },
          {
            "input": "text/xml;7a758876-f40e-11ee-998b-0242abgh0003",
            "output": "application/xml"
          },
          {
            "input": "image/png",
            "output": "image/png"
          },
          {
            "input": "image/jpe",
            "output": ""
          },
          {
            "input": "application/png",
            "output": ""
          },
          {
            "input": "random/png",
            "output": ""
          },
          {
            "input": "application/abcd",
            "output": ""
          }
        ]
        """#

    @Test
    func `minimizes every listed case of the web platform tests`() throws {
        let document = try IETF.RFC.`8259`.Decode.parse([Byte](utf8: Self.cases))
        var count = 0
        for element in try #require(document.array) where element.string == nil {
            let input = try #require(element["input"]?.string)
            let type = try WHATWG.MIMESniff.MIMEType(input)
            // SOURCE: the cases take a browser, which supports image/png among these.
            let minimized = type.minimized { $0.essence == "image/png" }
            #expect(minimized == element["output"]?.string, "\(input.debugDescription)")
            count += 1
        }
        #expect(count == 37)
    }
}
