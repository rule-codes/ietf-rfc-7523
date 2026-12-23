import IETF_RFC_7523
import Testing

enum `IETF.RFC.7523 Tests` {}

extension `IETF.RFC.7523 Tests` {
    @Suite struct `RFC Example` {}
    @Suite struct Unit {}
    @Suite struct `Edge Case` {}
}

extension `IETF.RFC.7523 Tests` {

    typealias Assertion = IETF.RFC.`7523`.Assertion
    typealias Claims = IETF.RFC.`7523`.Claims

    static let signature: [Byte] = [0x27, 0xd9, 0x7e, 0x66, 0x1c, 0x0f].map { Byte(UInt8($0)) }

    static func claims(
        audience: [String] = ["https://as.example.com/token.oauth2"]
    ) throws(IETF.RFC.`7523`.Error)
        -> Claims
    {
        try Claims(
            issuer: "https://jwt-idp.example.com",
            subject: "mailto:mike@example.com",
            audience: audience,
            expiration: 1_300_819_380,
            notBefore: 1_300_815_780,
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
            claims: IETF.RFC.`7523`.Claims(
                issuer: "s6BhdRkqt3",
                subject: "s6BhdRkqt3",
                audience: ["https://as.example.com/token.oauth2"],
                expiration: 1_300_819_380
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
        #expect(try IETF.RFC.`7523`.Claims(json: claims.json) == claims)
        #expect(claims.json["aud"] == .array(["a", "b"]))
        #expect(try `IETF.RFC.7523 Tests`.claims().json["aud"] == .string("https://as.example.com/token.oauth2"))
    }

    @Test
    func `3 an assertion is read back from its text`() throws {
        let unsigned = try IETF.RFC.`7523`.Assertion.Unsigned(
            header: .init(algorithm: "HS256"),
            claims: `IETF.RFC.7523 Tests`.claims()
        )
        let jwt = try unsigned.signed(`IETF.RFC.7523 Tests`.signature)
        #expect(jwt.signingInput == unsigned.signingInput)
        #expect(try IETF.RFC.`7523`.Assertion(jwt.text) == jwt)
        #expect(jwt.header.algorithm == "HS256")
    }

    @Test
    func `3 the audience, expiry and not before are checked`() throws {
        let claims = try `IETF.RFC.7523 Tests`.claims()
        try claims.check(audience: "https://as.example.com/token.oauth2", at: 1_300_816_000)
        #expect(throws: IETF.RFC.`7523`.Error.audience("https://other.example.com")) {
            try claims.check(audience: "https://other.example.com", at: 1_300_816_000)
        }
        #expect(throws: IETF.RFC.`7523`.Error.expired) {
            try claims.check(audience: "https://as.example.com/token.oauth2", at: 1_300_819_380)
        }
        #expect(throws: IETF.RFC.`7523`.Error.notYetValid) {
            try claims.check(audience: "https://as.example.com/token.oauth2", at: 1_300_815_779)
        }
    }

    @Test
    func `2.1 another grant type holds no JWT`() throws {
        let request = try IETF.RFC.`7521`.Grant.Request(
            type: IETF.RFC.`3986`.URI("urn:ietf:params:oauth:grant-type:saml2-bearer"),
            assertion: .init("PHNhbWxwOl...ZT4")
        )
        #expect(try IETF.RFC.`7523`.Grant.jwt(in: request) == nil)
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
        #expect(throws: IETF.RFC.`7523`.Error.missingClaim(name)) { try IETF.RFC.`7523`.Assertion(token) }
    }

    @Test
    func `3 an expiry that is not a whole number is refused`() throws {
        let token = try `IETF.RFC.7523 Tests`.token(
            header: #"{"alg":"ES256"}"#,
            payload: #"{"iss":"a","sub":"b","aud":"c","exp":"soon"}"#
        )
        #expect(throws: IETF.RFC.`7523`.Error.invalidClaim("exp", reason: "is not a number")) {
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

    @Test
    func `3 a registered claim given as an extension is refused`() {
        #expect(throws: IETF.RFC.`7523`.Error.invalidClaim("exp", reason: "is given as an extension")) {
            try IETF.RFC.`7523`.Claims(
                issuer: "a",
                subject: "b",
                audience: ["c"],
                expiration: 1,
                extensions: ["exp": .number(.init(2))]
            )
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
            claims: `IETF.RFC.7523 Tests`.claims()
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
