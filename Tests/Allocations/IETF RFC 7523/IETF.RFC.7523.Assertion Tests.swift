#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import Byte
    import IETF_RFC_7523
    import Testing
    import Time

    extension Allocations {
        typealias Assertion = IETF.RFC.`7523`.Assertion

        static func unsigned() throws -> Assertion.Unsigned {
            try .init(header: .init(algorithm: "ES256"), claims: claims())
        }

        static func claims() throws -> IETF.RFC.`7519`.JWT.Claims {
            try .init(issuer: "a", subject: "b", audience: ["c"], expiration: Time.Instant(secondsSinceUnixEpoch: 1))
        }

        @Test
        func `IETF.RFC.7523.Assertion.Unsigned.init(header:claims:) writes the header and the claims once`() throws {
            let header = try IETF.RFC.`7515`.Header(algorithm: "ES256")
            let claims = try Self.claims()
            // CEILING: the header and the claims are each written as JSON and then as Base64URL.
            Self.record("IETF.RFC.`7523`.Assertion.Unsigned.init(header:claims:)", expected: 8) {
                Benchmark.consume(
                    Result { () throws(IETF.RFC.`7523`.Error) in try Assertion.Unsigned(header: header, claims: claims) }
                )
            }
        }

        @Test
        func `IETF.RFC.7523.Assertion.Unsigned.signed(_:) copies nothing`() throws {
            let unsigned = try Self.unsigned()
            let signature = [Byte](utf8: "signature")
            Self.record("IETF.RFC.`7523`.Assertion.Unsigned.signed(_:)", expected: 0) {
                Benchmark.consume(Result { () throws(IETF.RFC.`7523`.Error) in try unsigned.signed(signature) })
            }
        }

        @Test
        func `IETF.RFC.7523.Assertion.init(_: String) reads a signed JWT`() throws {
            let text = try Self.unsigned().signed([Byte](utf8: "signature")).text
            // CEILING: three parts are read from Base64URL, and the header and the claims from JSON.
            Self.record("IETF.RFC.`7523`.Assertion.init(_: String)", expected: 14) {
                Benchmark.consume(Result { () throws(IETF.RFC.`7523`.Error) in try Assertion(text) })
            }
        }
    }
#endif
