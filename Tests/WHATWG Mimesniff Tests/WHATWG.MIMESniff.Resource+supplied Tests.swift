import Testing
import WHATWG_Mimesniff

@Suite
struct `WHATWG.MIMESniff.Resource+supplied Tests` {
    @Test
    func `takes the last content type, and none where that is no MIME type`() {
        #expect(WHATWG.MIMESniff.Resource(contentTypes: ["a/b", "c/d"]).supplied?.essence == "c/d")
        #expect(WHATWG.MIMESniff.Resource(contentTypes: ["a/b", "bogus"]).supplied == nil)
        #expect(WHATWG.MIMESniff.Resource(contentTypes: []) == WHATWG.MIMESniff.Resource())
    }
}
