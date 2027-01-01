import IETF_RFC_7523
import Testing
import Time

enum `IETF.RFC.7523 Tests` {}

extension `IETF.RFC.7523 Tests` {
    @Suite struct `RFC Example` {}
    @Suite struct Unit {}
    @Suite struct `Edge Case` {}
}

extension `IETF.RFC.7523 Tests` {

    typealias Assertion = IETF.RFC.`7523`.Assertion
    typealias Claims = IETF.RFC.`7519`.JWT.Claims

    static let signature: [Byte] = [0x27, 0xd9, 0x7e, 0x66, 0x1c, 0x0f].map { Byte(UInt8($0)) }

    static func moment(_ seconds: Int64) -> Time.Instant {
        Time.Instant(secondsSinceUnixEpoch: seconds)
    }

    static func claims(
        audience: [String] = ["https://as.example.com/token.oauth2"]
    ) throws(IETF.RFC.`7519`.JWT.Claims.Error)
        -> Claims
    {
        try Claims(
            issuer: "https://jwt-idp.example.com",
            subject: "mailto:mike@example.com",
            audience: audience,
            expiration: moment(1_300_819_380),
            notBefore: moment(1_300_815_780),
            extensions: ["http://claims.example.com/member": .bool(true)]
        )
    }

    static func token(header: String, payload: String, signature: [Byte] = signature) throws(IETF.RFC.`7519`.JWT.Error) -> IETF.RFC.`7519`.JWT {
        try IETF.RFC.`7519`.JWT(header: [Byte](utf8: header), payload: [Byte](utf8: payload), signature: signature)
    }
}

extension `IETF.RFC.7523 Tests`.`RFC Example` {

    @Test
    func `2.1 a JWT is written as an authorization grant`() throws {
        let jwt = try IETF.RFC.`7523`.Assertion.Unsigned(
            header: .init(algorithm: "ES256", identifier: "16"),
            claims: `IETF.RFC.7523 Tests`.claims()
        )
        .signed(`IETF.RFC.7523 Tests`.signature)
        let request = try IETF.RFC.`7523`.Grant.request(jwt: jwt)
        #expect(
            request.body.hasPrefix(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"
                    + "&assertion=eyJhbGciOiJFUzI1NiIsImtpZCI6IjE2In0.eyJpc3Mi"
            )
        )
        let read = try IETF.RFC.`7521`.Grant.Request(body: request.body)
        #expect(read == request)
        #expect(try IETF.RFC.`7523`.Grant.jwt(in: read) == jwt)
        #expect(try IETF.RFC.`7523`.Grant.jwt(in: read)?.claims.issuer == "https://jwt-idp.example.com")
    }

    @Test
    func `2.2 a JWT authenticates the client of a code grant`() throws {
        let jwt = try IETF.RFC.`7523`.Assertion.Unsigned(
            header: .init(algorithm: "RS256", identifier: "22"),
            claims: IETF.RFC.`7519`.JWT.Claims(
                issuer: "s6BhdRkqt3",
                subject: "s6BhdRkqt3",
                audience: ["https://as.example.com"],
                expiration: `IETF.RFC.7523 Tests`.moment(1_300_819_380)
            )
        )
        .signed(`IETF.RFC.7523 Tests`.signature)
        let request = try IETF.RFC.`7521`.Token.request(
            code: .init("n0esc3NRze7LTCu7iYzS6a5acc3f0ogp4"),
            clientAuthentication: IETF.RFC.`7523`.Client.authentication(jwt: jwt)
        )
        #expect(
            request.body.hasPrefix(
                "grant_type=authorization_code&code=n0esc3NRze7LTCu7iYzS6a5acc3f0ogp4"
                    + "&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
                    + "&client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi"
            )
        )
        let read = try IETF.RFC.`6749`.Token.Request(body: request.body)
        #expect(read == request)
        let authentication = try IETF.RFC.`7521`.Token.clientAuthentication(in: read)
        #expect(try authentication.flatMap { try IETF.RFC.`7523`.Client.jwt(in: $0) } == jwt)
    }
}

extension `IETF.RFC.7523 Tests`.Unit {

    @Test
    func `3 the claims are written and read back`() throws {
        let claims = try `IETF.RFC.7523 Tests`.claims(audience: ["a", "b"])
        let assertion = try IETF.RFC.`7523`.Assertion.Unsigned(header: .init(algorithm: "ES256"), claims: claims)
            .signed(`IETF.RFC.7523 Tests`.signature)
        #expect(try IETF.RFC.`7523`.Assertion(assertion.text).claims == claims)
    }

    @Test
    func `3 an assertion is read back from its text`() throws {
        let unsigned = try IETF.RFC.`7523`.Assertion.Unsigned(
            header: .init(algorithm: "HS256"),
            claims: `IETF.RFC.7523 Tests`.claims()
        )
        let jwt = try unsigned.signed(`IETF.RFC.7523 Tests`.signature)
        #expect(unsigned.header.algorithm == "HS256")
        #expect(jwt.signingInput == unsigned.signingInput)
        #expect(try IETF.RFC.`7523`.Assertion(jwt.text) == jwt)
        #expect(jwt.header.algorithm == "HS256")
    }

    @Test
    func `2.1 another grant type holds no JWT`() throws {
        let request = try IETF.RFC.`7521`.Grant.Request(
            type: IETF.RFC.`3986`.URI("urn:ietf:params:oauth:grant-type:saml2-bearer"),
            assertion: .init("PHNhbWxwOl...ZT4")
        )
        #expect(try IETF.RFC.`7523`.Grant.jwt(in: request) == nil)
    }

    @Test
    func `2.2 another client assertion type holds no JWT`() throws {
        let authentication = try IETF.RFC.`7521`.Client.Authentication(
            type: IETF.RFC.`3986`.URI("urn:ietf:params:oauth:client-assertion-type:saml2-bearer"),
            assertion: .init("PHNhbWxwOl...ZT4")
        )
        #expect(try IETF.RFC.`7523`.Client.jwt(in: authentication) == nil)
    }
}

extension `IETF.RFC.7523 Tests`.`Edge Case` {

    @Test
    func `3 a JWT without a signature is refused`() throws {
        let token = try `IETF.RFC.7523 Tests`.token(
            header: #"{"alg":"ES256"}"#,
            payload: #"{"iss":"a","sub":"b","aud":"c","exp":1}"#,
            signature: []
        )
        #expect(throws: IETF.RFC.`7523`.Error.unsigned) { try IETF.RFC.`7523`.Assertion(token) }
    }

    @Test
    func `3 the algorithm none is refused`() throws {
        let token = try `IETF.RFC.7523 Tests`.token(
            header: #"{"alg":"none"}"#,
            payload: #"{"iss":"a","sub":"b","aud":"c","exp":1}"#
        )
        #expect(throws: IETF.RFC.`7523`.Error.invalidAlgorithm("none")) { try IETF.RFC.`7523`.Assertion(token) }
    }

    @Test
    func `3 an assertion with the algorithm none is not written`() throws {
        let claims = try `IETF.RFC.7523 Tests`.claims()
        #expect(throws: IETF.RFC.`7523`.Error.invalidAlgorithm("none")) {
            try IETF.RFC.`7523`.Assertion.Unsigned(header: .init(algorithm: "none"), claims: claims)
        }
    }

    @Test
    func `3 an assertion is not signed with an empty signature`() throws {
        let unsigned = try IETF.RFC.`7523`.Assertion.Unsigned(
            header: .init(algorithm: "ES256"),
            claims: `IETF.RFC.7523 Tests`.claims()
        )
        #expect(throws: IETF.RFC.`7523`.Error.unsigned) { try unsigned.signed([]) }
    }

    @Test
    func `3 text that is not a JWT is refused`() {
        #expect(throws: IETF.RFC.`7523`.Error.invalidToken(.signature(.periods(0)))) {
            try IETF.RFC.`7523`.Assertion("abc")
        }
    }

    @Test
    func `3 a header with an unknown critical parameter is refused`() {
        #expect(throws: IETF.RFC.`7519`.JWT.Error.signature(.notUnderstood("b64"))) {
            try `IETF.RFC.7523 Tests`.token(header: #"{"alg":"ES256","crit":["b64"],"b64":false}"#, payload: "{}")
        }
    }

    @Test(arguments: ["iss", "sub", "aud", "exp"])
    func `3 a JWT without a required claim is refused`(_ name: String) throws {
        var members = [#""iss":"a""#, #""sub":"b""#, #""aud":"c""#, #""exp":1"#]
        members.removeAll { $0.hasPrefix("\"\(name)\"") }
        let token = try `IETF.RFC.7523 Tests`.token(
            header: #"{"alg":"ES256"}"#,
            payload: "{" + members.joined(separator: ",") + "}"
        )
        #expect(throws: IETF.RFC.`7523`.Error.claims(.missing(name))) { try IETF.RFC.`7523`.Assertion(token) }
    }

    @Test
    func `3 an expiry that is not a number is refused`() throws {
        let token = try `IETF.RFC.7523 Tests`.token(
            header: #"{"alg":"ES256"}"#,
            payload: #"{"iss":"a","sub":"b","aud":"c","exp":"soon"}"#
        )
        #expect(throws: IETF.RFC.`7523`.Error.claims(.invalid("exp", reason: "is not a number"))) {
            try IETF.RFC.`7523`.Assertion(token)
        }
    }

    @Test
    func `2.1 a jwt-bearer grant that holds no JWT is refused`() throws {
        let request = try IETF.RFC.`7521`.Grant.Request(
            body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=abc"
        )
        #expect(throws: IETF.RFC.`6749`.Error.self) { try IETF.RFC.`7523`.Grant.jwt(in: request) }
    }

    @Test(arguments: [
        (#""iss":"""#, "iss", "is empty"),
        (#""sub":"""#, "sub", "is empty"),
        (#""aud":[]"#, "aud", "names no audience"),
        (#""aud":["c",""]"#, "aud", "names an empty audience"),
        (#""jti":"""#, "jti", "is empty"),
    ])
    func `3 an empty required claim or identifier is refused`(member: String, name: String, reason: String) throws {
        var members = [#""iss":"a""#, #""sub":"b""#, #""aud":"c""#, #""exp":1"#]
        members.removeAll { $0.hasPrefix("\"\(name)\"") }
        members.append(member)
        let token = try `IETF.RFC.7523 Tests`.token(
            header: #"{"alg":"ES256"}"#,
            payload: "{" + members.joined(separator: ",") + "}"
        )
        #expect(throws: IETF.RFC.`7523`.Error.claims(.invalid(name, reason: reason))) {
            try IETF.RFC.`7523`.Assertion(token)
        }
    }

    @Test
    func `3 an expiry with a fraction is accepted`() throws {
        let token = try `IETF.RFC.7523 Tests`.token(
            header: #"{"alg":"ES256"}"#,
            payload: #"{"iss":"a","sub":"b","aud":"c","exp":1.5}"#
        )
        #expect(try IETF.RFC.`7523`.Assertion(token).claims.expiration?.nanoseconds == 500_000_000)
    }

    @Test
    func `3 claims without what the profile requires are not written`() throws {
        let empty = try `IETF.RFC.7523 Tests`.Claims()
        #expect(throws: IETF.RFC.`7523`.Error.claims(.missing("iss"))) {
            try IETF.RFC.`7523`.Assertion.Unsigned(header: .init(algorithm: "ES256"), claims: empty)
        }
    }
}

extension `IETF.RFC.7523 Tests`.Unit {

    @Test
    func `an assertion gives its signature and writes itself as its compact text`() throws {
        let assertion = try IETF.RFC.`7523`.Assertion.Unsigned(
            header: .init(algorithm: "ES256"),
            claims: `IETF.RFC.7523 Tests`.claims()
        )
        .signed(`IETF.RFC.7523 Tests`.signature)

        #expect(assertion.signature == `IETF.RFC.7523 Tests`.signature)
        #expect(try IETF.RFC.`7523`.Assertion(assertion.description) == assertion)
    }

    @Test
    func `a grant with its client's authentication carries the same assertion`() throws {
        let assertion = try IETF.RFC.`7523`.Assertion.Unsigned(
            header: .init(algorithm: "ES256"),
            claims: `IETF.RFC.7523 Tests`.claims(audience: ["https://as.example.com"])
        )
        .signed(`IETF.RFC.7523 Tests`.signature)
        let request = try IETF.RFC.`7523`.Grant.request(
            jwt: assertion,
            clientAuthentication: IETF.RFC.`7523`.Client.authentication(jwt: assertion)
        )

        #expect(try IETF.RFC.`7523`.Grant.jwt(in: request) == assertion)
        #expect(
            request.body.contains(
                "&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
                    + "&client_assertion=" + assertion.text
            )
        )
    }
}

extension `IETF.RFC.7523 Tests`.`Edge Case` {

    static func severalAudiences() throws -> IETF.RFC.`7523`.Assertion {
        try IETF.RFC.`7523`.Assertion.Unsigned(
            header: .init(algorithm: "ES256"),
            claims: `IETF.RFC.7523 Tests`.claims(audience: ["https://as.example.com", "https://other.example.com"])
        )
        .signed(`IETF.RFC.7523 Tests`.signature)
    }

    static let refusal = IETF.RFC.`6749`.Error.invalidParameter(
        "client_assertion",
        reason: "\(IETF.RFC.`7523`.Error.claims(.invalid("aud", reason: "names more than one audience")))"
    )

    @Test
    func `RFC 10070 4 a JWT with several audiences does not authenticate a client`() throws {
        let jwt = try Self.severalAudiences()
        #expect(throws: Self.refusal) { try IETF.RFC.`7523`.Client.authentication(jwt: jwt) }
    }

    @Test
    func `RFC 10070 4 a client assertion with several audiences is refused`() throws {
        let authentication = try IETF.RFC.`7521`.Client.Authentication(
            type: IETF.RFC.`7523`.Client.type,
            assertion: .init(Self.severalAudiences().text)
        )
        #expect(throws: Self.refusal) { try IETF.RFC.`7523`.Client.jwt(in: authentication) }
    }

    @Test
    func `RFC 10070 4 an authorization grant keeps several audiences`() throws {
        let jwt = try Self.severalAudiences()
        let request = try IETF.RFC.`7523`.Grant.request(jwt: jwt)
        #expect(try IETF.RFC.`7523`.Grant.jwt(in: request) == jwt)
    }
}
