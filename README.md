# ietf-rfc-7523

An independent implementation of IETF RFC 7523. Not affiliated with, endorsed by or certified by the IETF.

Use this package when an OAuth 2.0 client presents a JSON Web Token as a grant or as its client authentication (RFC 7523).

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-7523", branch: "main")`
- `.product(name: "IETF RFC 7523", package: "ietf-rfc-7523")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Storage` here has the same name as the one of supabase/supabase-swift; to use both, write:

`.product(name: "Storage", package: "supabase-swift", moduleAliases: ["Storage": "SupabaseStorage"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 7523` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_7523

- `IETF.RFC.7523` (enum)
- `IETF.RFC.7523.Assertion` (struct)
- `IETF.RFC.7523.Assertion.Unsigned` (struct)
- `IETF.RFC.7523.Client` (enum)
- `IETF.RFC.7523.Error` (enum)
- `IETF.RFC.7523.Grant` (enum)
