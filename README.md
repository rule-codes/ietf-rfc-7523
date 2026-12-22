# ietf-rfc-7523

Use this package when an OAuth 2.0 client sends a JSON Web Token to the token endpoint, or when a server reads one. RFC 7523 is the JWT profile of the assertion framework of RFC 7521. Make the claims with `IETF.RFC.`7523`.Claims`, make an `IETF.RFC.`7523`.Assertion.Unsigned` from the algorithm, an optional key identifier and the claims, sign its `signingInput` yourself, and give the signature to `signed(_:)`. To use the JWT as an authorization grant, make an `IETF.RFC.`7523`.Grant.request(jwt:)` and send its `body`. To authenticate the client (`private_key_jwt`), pass `IETF.RFC.`7523`.Client.authentication(jwt:)` as `clientAuthentication:` to a token request. A server reads the JWT back with `IETF.RFC.`7523`.Grant.jwt(in:)` or `IETF.RFC.`7523`.Client.jwt(in:)`, checks the signature itself, and checks the claims with `check(audience:at:)`. The package makes no HTTP requests and does not sign or verify signatures.

Class: standard.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-7523", branch: "main")`
- `.product(name: "IETF RFC 7523", package: "ietf-rfc-7523")`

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
- `IETF.RFC.7523.Claims` (struct)
- `IETF.RFC.7523.Client` (enum)
- `IETF.RFC.7523.Error` (enum)
- `IETF.RFC.7523.Grant` (enum)

## Laws

- The grant type is `urn:ietf:params:oauth:grant-type:jwt-bearer` (`Grant.type`, section 2.1). The client assertion type is `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` (`Client.type`, section 2.2).
- The claims hold `iss`, `sub`, `aud` and `exp`, none empty (section 3). `nbf`, `iat` and `jti` are optional. Other claims are kept as `extensions`; a registered name there is refused.
- `aud` is written as a string when it names one audience and as an array when it names more. Both are read.
- A JWT has a signature or a MAC: one with an empty signature is refused as `unsigned`, and the algorithm `none` as `invalidAlgorithm`.
- `check(audience:at:)` refuses a JWT whose `aud` does not name the audience, whose `exp` is not later than the time, or whose `nbf` is later than the time.
- A grant request or client authentication of another type has no JWT (`Grant.jwt(in:)` and `Client.jwt(in:)` return nil). One of this profile's type whose assertion is not a valid JWT is refused as `invalidParameter`.
- Writing an assertion and reading it back gives an equal assertion.
