# whatwg-mimesniff

An independent implementation of WHATWG Mimesniff. Not affiliated with, endorsed by or certified by the WHATWG.

The WHATWG MIME Sniffing Standard: MIME types parsed and serialized, and the type of a resource told from its bytes.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Only this package's own tests cover it: no public test program and no public test data does.

## Install

- `.package(url: "https://github.com/rule-codes/whatwg-mimesniff", branch: "main")`
- `.product(name: "WHATWG Mimesniff", package: "whatwg-mimesniff")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `WHATWG Mimesniff` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### WHATWG_Mimesniff

- `WHATWG.MIMESniff` (enum)
- `WHATWG.MIMESniff.MIMEType` (struct)
- `WHATWG.MIMESniff.MIMEType.Error` (enum)
- `WHATWG.MIMESniff.MIMEType.Parameter` (struct)
- `WHATWG.MIMESniff.MIMEType.Parameter.Error` (enum)

## Left out

- Telling the type of a resource from its bytes (the standard's sniffing and pattern matching): not done yet, [rule-codes/Issues#418](https://github.com/rule-codes/Issues/issues/418)
- Minimizing a supported MIME type and the MIME type groups: not done yet, [rule-codes/Issues#419](https://github.com/rule-codes/Issues/issues/419)

## Notice

The notices of third-party material are in [NOTICE.md](NOTICE.md).
