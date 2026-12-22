public import IETF_RFC
public import IETF_RFC_6749
public import IETF_RFC_7521

extension IETF.RFC.`7523` {

    @frozen public enum Grant {}
}

extension IETF.RFC.`7523`.Grant {

    public static let type = IETF.RFC.`3986`.URI(unchecked: "urn:ietf:params:oauth:grant-type:jwt-bearer")

    public static func request(
        jwt: IETF.RFC.`7523`.Assertion,
        scope: IETF.RFC.`6749`.Scope? = nil,
        extensions: [IETF.RFC.`6749`.Parameter] = []
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`7521`.Grant.Request {
        try .init(
            type: type,
            assertion: jwt.framework(),
            scope: scope,
            extensions: extensions
        )
    }

    public static func request(
        jwt: IETF.RFC.`7523`.Assertion,
        scope: IETF.RFC.`6749`.Scope? = nil,
        clientAuthentication: IETF.RFC.`7521`.Client.Authentication,
        extensions: [IETF.RFC.`6749`.Parameter] = []
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`7521`.Grant.Request {
        try .init(
            type: type,
            assertion: jwt.framework(),
            scope: scope,
            clientAuthentication: clientAuthentication,
            extensions: extensions
        )
    }

    public static func jwt(
        in request: IETF.RFC.`7521`.Grant.Request
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`7523`.Assertion? {
        guard request.type.value == type.value else { return nil }
        return try IETF.RFC.`7523`.Assertion(request.assertion, parameter: "assertion")
    }
}
